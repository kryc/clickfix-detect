use super::{
    apply_end_of_parameters, bits, builtins, content, find_switch, limited, named_or_positional,
    output_value, pipeline, providers, recon, security_cmdlets, split_windows_command_line,
    trim_url_punctuation, ArtifactKind, Engine, EventKind, Host, NetworkIntent, ParsedSource,
    PowerShellEmulator, PowerShellError, TraceEvent, Value, URL_RE,
};

impl PowerShellEmulator {
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_command_words(
        &mut self,
        parser: &ParsedSource,
        statement: &str,
        words: Vec<String>,
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let mut words = words.into_iter();
        let Some(raw_command) = words.next() else {
            return Ok(None);
        };
        let command = self
            .expand_command_name(parser, &raw_command, host, depth)?
            .to_ascii_lowercase();
        let arguments =
            apply_end_of_parameters(self.expand_splat_arguments(words.collect::<Vec<_>>()));
        let arguments = arguments.as_slice();
        host.emit(
            TraceEvent::new(
                depth,
                Engine::PowerShell,
                EventKind::Command,
                format!("emulated PowerShell command {command}"),
            )
            .with_data("statement", limited(statement, 1_024)),
        );

        if let pipeline::PipelineDispatch::Handled(value) =
            self.execute_pipeline_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let content::ContentDispatch::Handled(value) =
            self.execute_content_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let providers::ProviderDispatch::Handled(value) =
            self.execute_provider_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let security_cmdlets::SecurityDispatch::Handled(value) =
            self.execute_security_command(&command, arguments, statement, host, depth)?
        {
            return Ok(value);
        }

        if let recon::ReconDispatch::Handled(value) =
            self.execute_recon_command(&command, arguments, host, depth)
        {
            return Ok(value);
        }

        if let bits::BitsDispatch::Handled(value) =
            self.execute_bits_command(parser, &command, arguments, host, depth)?
        {
            return Ok(value);
        }

        if let builtins::BuiltinDispatch::Handled(value) =
            self.execute_extended_command(parser, &command, arguments, statement, host, depth)?
        {
            return Ok(value);
        }

        match command.as_str() {
            "write-output" | "echo" => {
                let no_enumerate_index = find_switch(arguments, "-noenumerate");
                let no_enumerate = no_enumerate_index.is_some();
                let expressions = arguments
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| Some(*index) != no_enumerate_index)
                    .map(|(_, argument)| argument)
                    .collect::<Vec<_>>();
                let mut values = Vec::new();
                for expression in expressions {
                    let value = self.eval_command_argument(parser, expression, host, depth)?;
                    if !no_enumerate {
                        match value {
                            Value::Array(items) | Value::TypedArray { values: items, .. } => {
                                values.extend(items);
                                continue;
                            }
                            value => {
                                values.push(value);
                                continue;
                            }
                        }
                    }
                    values.push(value);
                }
                if values.is_empty() {
                    let input = self.variables.get("input").cloned().unwrap_or(Value::Null);
                    match input {
                        Value::Null if self.pipeline_input_active => {}
                        Value::Array(items) | Value::TypedArray { values: items, .. }
                            if !no_enumerate =>
                        {
                            values.extend(items);
                        }
                        value => values.push(value),
                    }
                }
                for value in &values {
                    self.push_stdout(value.as_string(), true);
                }
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell output",
                    )
                    .with_data(
                        "value",
                        limited(
                            &values
                                .iter()
                                .map(Value::as_string)
                                .collect::<Vec<_>>()
                                .join("\n"),
                            1_024,
                        ),
                    ),
                );
                Ok(Some(output_value(&values).unwrap_or(Value::Null)))
            }
            "write-host" => {
                let no_newline_index = find_switch(arguments, "-nonewline");
                let no_newline = if let Some(index) = no_newline_index {
                    if let Some((_, value)) = arguments[index].split_once(':') {
                        self.eval_expression(parser, value, host, depth)?.truthy()
                    } else {
                        true
                    }
                } else {
                    false
                };
                let output = arguments
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| Some(*index) != no_newline_index)
                    .map(|(_, argument)| {
                        self.eval_command_argument(parser, argument, host, depth)
                            .map(|value| value.as_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .join(" ");
                self.push_host_stdout(output.clone(), !no_newline);
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Output,
                        "captured PowerShell host output",
                    )
                    .with_data("value", limited(&output, 1_024)),
                );
                Ok(Some(Value::Null))
            }
            "invoke-expression" | "iex" => {
                let value = self.eval_joined_arguments(parser, arguments, host, depth)?;
                let script = value.as_string();
                host.add_artifact(
                    ArtifactKind::Script,
                    "invoke-expression.ps1",
                    "text/x-powershell",
                    script.as_bytes(),
                    depth,
                );
                host.check_analysis_limit()?;
                host.emit(
                    TraceEvent::new(
                        depth,
                        Engine::PowerShell,
                        EventKind::Command,
                        "recursively emulating Invoke-Expression",
                    )
                    .with_data("script", limited(&script, 1_024)),
                );
                self.execute_invoked_source(&script, host, depth + 1)
            }
            "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" => {
                self.execute_web_request_command(parser, &command, arguments, host, depth)
            }
            "start-process" | "saps" => {
                let program_expression =
                    named_or_positional(arguments, &["-filepath"], 0).unwrap_or_default();
                let program = self
                    .eval_expression(parser, program_expression, host, depth)?
                    .as_string();
                let argument_list =
                    named_or_positional(arguments, &["-argumentlist"], 1).unwrap_or_default();
                let args_value = self.eval_expression(parser, argument_list, host, depth)?;
                let args = match args_value {
                    Value::Array(values) | Value::TypedArray { values, .. } => {
                        values.into_iter().map(|value| value.as_string()).collect()
                    }
                    Value::Null => Vec::new(),
                    value => split_windows_command_line(&value.as_string()),
                };
                Ok(Some(
                    match self.request_process(
                        &program,
                        args,
                        "PowerShell Start-Process",
                        host,
                        depth,
                    )? {
                        Some(result) => self.process_result_object(&result, host, depth),
                        None => Value::Object("BlockedProcess".into()),
                    },
                ))
            }
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" | "cmd" | "cmd.exe" | "mshta"
            | "mshta.exe" | "wscript" | "wscript.exe" | "cscript" | "cscript.exe" | "rundll32"
            | "rundll32.exe" | "regsvr32" | "regsvr32.exe" | "regasm" | "regasm.exe"
            | "msbuild" | "msbuild.exe" | "wmic" | "wmic.exe" | "schtasks" | "schtasks.exe"
            | "cmdkey" | "cmdkey.exe" | "certutil" | "certutil.exe" | "bitsadmin"
            | "bitsadmin.exe" | "find" | "find.exe" | "findstr" | "findstr.exe" | "more"
            | "more.com" | "sort.exe" => {
                let mut args = Vec::new();
                let mut verbatim = false;
                for argument in arguments {
                    if argument == "--%" {
                        verbatim = true;
                        continue;
                    }
                    if verbatim {
                        args.push(argument.clone());
                    } else {
                        args.push(
                            self.eval_command_argument(parser, argument, host, depth)?
                                .as_string(),
                        );
                    }
                }
                match self.request_process_with_stdin(
                    &command,
                    args,
                    "PowerShell command",
                    host,
                    depth,
                )? {
                    Some(result) => Ok(Some(self.consume_process_output(&result, host, depth))),
                    None => Ok(Some(Value::Object("BlockedProcess".into()))),
                }
            }
            _ if self.functions.contains_key(&command) => {
                if let Some(function) = self.functions.get(&command).cloned() {
                    self.execute_function(parser, &function, arguments, host, depth + 1)
                } else {
                    Ok(None)
                }
            }
            _ => {
                for url in URL_RE.find_iter(statement) {
                    host.network_intent(NetworkIntent {
                        method: "GET".into(),
                        url: trim_url_punctuation(url.as_str()),
                        origin: format!("unmodeled PowerShell command {command}"),
                        depth,
                    });
                }
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    &format!("unsupported PowerShell command: {command}"),
                );
                Ok(None)
            }
        }
    }
}
