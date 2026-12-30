use super::{
    decode_utf8, merge_branch_variables, normalize_variable, read_optional_file, values_equal,
    wildcard_match, Engine, EventKind, FlowControl, Host, ParsedSource, PowerShellEmulator,
    PowerShellError, Statement, TraceEvent, Value,
};
use crate::ast::{
    DoStatement, ForStatement, ForeachStatement, IfBranch, IfStatement, SwitchInput,
    SwitchMatching, SwitchStatement, TryStatement, WhileStatement,
};

impl PowerShellEmulator {
    pub(super) fn execute_ast_if(
        &mut self,
        parser: &ParsedSource,
        statement: &IfStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let condition =
            self.eval_expression(parser, parser.text(statement.condition.range), host, depth)?;
        if condition.truthy() {
            return self.execute_script(parser, parser.text(statement.then_body), host, depth + 1);
        }

        if matches!(condition, Value::Null) {
            host.unsupported(
                Engine::PowerShell,
                depth,
                "condition could not be resolved; emulating both branches speculatively",
            );
            let baseline = self.variables.clone();
            let baseline_stdout = self.stdout.len();
            let mut then_branch = self.clone();
            let then_value = then_branch.execute_script(
                parser,
                parser.text(statement.then_body),
                host,
                depth + 1,
            )?;
            let mut else_branch = self.clone();
            let else_value = match &statement.else_branch {
                Some(IfBranch::ElseIf(nested)) => {
                    else_branch.execute_ast_if(parser, nested, host, depth)?
                }
                Some(IfBranch::Else(body)) => {
                    else_branch.execute_script(parser, parser.text(*body), host, depth + 1)?
                }
                None => None,
            };
            self.variables =
                merge_branch_variables(&baseline, &then_branch.variables, &else_branch.variables);
            self.stdout
                .extend(then_branch.stdout.into_iter().skip(baseline_stdout));
            self.stdout
                .extend(else_branch.stdout.into_iter().skip(baseline_stdout));
            return Ok(then_value.or(else_value));
        }
        match &statement.else_branch {
            Some(IfBranch::ElseIf(nested)) => self.execute_ast_if(parser, nested, host, depth),
            Some(IfBranch::Else(body)) => {
                self.execute_script(parser, parser.text(*body), host, depth + 1)
            }
            None => Ok(None),
        }
    }

    pub(super) fn execute_ast_foreach(
        &mut self,
        parser: &ParsedSource,
        statement: &ForeachStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let variable = normalize_variable(parser.text(statement.variable));
        let values =
            self.eval_expression(parser, parser.text(statement.values.range), host, depth)?;
        let values = match values {
            Value::Array(values) | Value::TypedArray { values, .. } => values,
            value => vec![value],
        };
        let mut last = None;
        for (index, value) in values.into_iter().enumerate() {
            if index >= host.limits().max_loop_iterations {
                host.emit(TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::LimitReached,
                    "foreach iteration limit reached",
                ));
                break;
            }
            self.variables.insert(variable.clone(), value);
            last = self.execute_script(parser, parser.text(statement.body), host, depth + 1)?;
            match self.flow.take() {
                FlowControl::None | FlowControl::Continue => {}
                FlowControl::Break => break,
                flow @ (FlowControl::Return(_) | FlowControl::Exit(_)) => {
                    self.flow = flow;
                    break;
                }
            }
        }
        Ok(last)
    }

    pub(super) fn execute_ast_while(
        &mut self,
        parser: &ParsedSource,
        statement: &WhileStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        self.execute_ast_loop(
            parser,
            &statement.condition,
            statement.body,
            None,
            false,
            host,
            depth,
        )
    }

    pub(super) fn execute_ast_for(
        &mut self,
        parser: &ParsedSource,
        statement: &ForStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        self.execute_parsed_statement(parser, &statement.initialization, host, depth)?;
        self.execute_ast_loop(
            parser,
            &statement.condition,
            statement.body,
            Some(&statement.iteration),
            false,
            host,
            depth,
        )
    }

    pub(super) fn execute_ast_do(
        &mut self,
        parser: &ParsedSource,
        statement: &DoStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let mut last = None;
        for index in 0..host.limits().max_loop_iterations {
            last = self.execute_script(parser, parser.text(statement.body), host, depth + 1)?;
            match self.flow.take() {
                FlowControl::None | FlowControl::Continue => {}
                FlowControl::Break => break,
                flow @ (FlowControl::Return(_) | FlowControl::Exit(_)) => {
                    self.flow = flow;
                    break;
                }
            }
            let matches = self
                .eval_expression(parser, parser.text(statement.condition.range), host, depth)?
                .truthy();
            if matches == statement.until {
                break;
            }
            if index + 1 == host.limits().max_loop_iterations {
                host.emit(TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::LimitReached,
                    "do-loop iteration limit reached",
                ));
            }
        }
        Ok(last)
    }

    pub(super) fn execute_ast_switch(
        &mut self,
        parser: &ParsedSource,
        statement: &SwitchStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let value =
            self.eval_expression(parser, parser.text(statement.condition.range), host, depth)?;
        let values = if statement.input == SwitchInput::File {
            let path = value.as_string();
            read_optional_file(host, &path, depth)?.map_or_else(
                || vec![Value::Null],
                |bytes| {
                    decode_utf8(&bytes)
                        .lines()
                        .map(|line| Value::String(line.into()))
                        .collect()
                },
            )
        } else {
            match value {
                Value::Array(values) | Value::TypedArray { values, .. } => values,
                value => vec![value],
            }
        };
        let mut last = None;
        let mut matched_any = false;
        for value in values {
            self.variables.insert("_".into(), value.clone());
            for case in &statement.cases {
                let Some(label) = &case.label else {
                    continue;
                };
                let pattern =
                    self.eval_expression(parser, parser.text(label.range), host, depth)?;
                let matched = match statement.matching {
                    SwitchMatching::Regex => {
                        let mut builder = regex::RegexBuilder::new(&pattern.as_string());
                        builder.case_insensitive(!statement.case_sensitive);
                        builder
                            .build()
                            .is_ok_and(|regex| regex.is_match(&value.as_string()))
                    }
                    SwitchMatching::Wildcard => wildcard_match(
                        &value.as_string(),
                        &pattern.as_string(),
                        statement.case_sensitive,
                    ),
                    SwitchMatching::Exact => {
                        values_equal(&value, &pattern, statement.case_sensitive)
                    }
                };
                if matched {
                    matched_any = true;
                    last = self.execute_script(parser, parser.text(case.body), host, depth + 1)?;
                    match self.flow.take() {
                        FlowControl::Break => return Ok(last),
                        flow @ (FlowControl::Return(_) | FlowControl::Exit(_)) => {
                            self.flow = flow;
                            return Ok(last);
                        }
                        FlowControl::None | FlowControl::Continue => {}
                    }
                }
            }
        }
        if !matched_any {
            if let Some(default) = statement.cases.iter().find(|case| case.label.is_none()) {
                last = self.execute_script(parser, parser.text(default.body), host, depth + 1)?;
            }
        }
        Ok(last)
    }

    pub(super) fn execute_ast_try(
        &mut self,
        parser: &ParsedSource,
        statement: &TryStatement,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let mut result =
            match self.execute_script(parser, parser.text(statement.body), host, depth + 1) {
                Ok(value) => Ok(value),
                Err(error) => {
                    if let Some(catch_body) = statement.catch_body {
                        self.variables
                            .insert("_".into(), Value::String(error.to_string()));
                        self.variables.insert(
                            "error".into(),
                            Value::Array(vec![Value::String(error.to_string())]),
                        );
                        self.execute_script(parser, parser.text(catch_body), host, depth + 1)
                    } else {
                        Err(error)
                    }
                }
            };
        if let Some(finally_body) = statement.finally_body {
            match self.execute_script(parser, parser.text(finally_body), host, depth + 1) {
                Err(error) => result = Err(error),
                Ok(Some(value)) => result = Ok(Some(value)),
                Ok(None) => {}
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_ast_loop(
        &mut self,
        parser: &ParsedSource,
        condition: &crate::ast::Expression,
        body: crate::tokenizer::Span,
        iteration: Option<&Statement>,
        until: bool,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let mut last = None;
        for index in 0..host.limits().max_loop_iterations {
            let matches = self
                .eval_expression(parser, parser.text(condition.range), host, depth)?
                .truthy();
            if matches == until {
                break;
            }
            last = self.execute_script(parser, parser.text(body), host, depth + 1)?;
            match self.flow.take() {
                FlowControl::None | FlowControl::Continue => {}
                FlowControl::Break => break,
                flow @ (FlowControl::Return(_) | FlowControl::Exit(_)) => {
                    self.flow = flow;
                    break;
                }
            }
            if let Some(iteration) = iteration {
                self.execute_parsed_statement(parser, iteration, host, depth)?;
            }
            if index + 1 == host.limits().max_loop_iterations {
                host.emit(TraceEvent::new(
                    depth,
                    Engine::PowerShell,
                    EventKind::LimitReached,
                    "loop iteration limit reached",
                ));
            }
        }
        Ok(last)
    }
}
