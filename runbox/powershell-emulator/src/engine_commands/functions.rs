use super::{
    output_value, Engine, FlowControl, FunctionDefinition, Host, PowerShellEmulator,
    PowerShellError, Value,
};
use crate::parser::ParsedSource;

impl PowerShellEmulator {
    pub(crate) fn execute_function(
        &mut self,
        argument_parser: &ParsedSource,
        function: &FunctionDefinition,
        arguments: &[String],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<Option<Value>, PowerShellError> {
        let values = arguments
            .iter()
            .map(|argument| self.eval_expression(argument_parser, argument, host, depth))
            .collect::<Result<Vec<_>, _>>()?;
        let outer_variables = self.variables.clone();
        let executed = self.execute_function_body(function, &values, host, depth);
        let globals = self
            .variables
            .iter()
            .filter(|(name, _)| name.starts_with("global:"))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.variables = outer_variables;
        self.variables.extend(globals);
        let (result, output) = executed?;
        let flow = self.flow.take();
        match flow {
            FlowControl::Return(value) => Ok(value.or_else(|| output_value(&output)).or(result)),
            FlowControl::Exit(value) => {
                self.flow = FlowControl::Exit(value.clone());
                Ok(value.or_else(|| output_value(&output)).or(result))
            }
            FlowControl::Break | FlowControl::Continue => {
                host.unsupported(
                    Engine::PowerShell,
                    depth,
                    "break or continue escaped a function body",
                );
                Ok(output_value(&output).or(result))
            }
            FlowControl::None => Ok(output_value(&output).or(result)),
        }
    }

    fn execute_function_body(
        &mut self,
        function: &FunctionDefinition,
        values: &[Value],
        host: &mut dyn Host,
        depth: usize,
    ) -> Result<(Option<Value>, Vec<Value>), PowerShellError> {
        self.variables
            .insert("args".into(), Value::Array(values.to_vec()));
        for (index, parameter) in function.parameters.iter().enumerate() {
            let value = if let Some(value) = values.get(index).cloned() {
                value
            } else if let Some(default) = &parameter.default {
                self.eval_expression(
                    &function.parser,
                    function.parser.text(*default),
                    host,
                    depth,
                )?
            } else {
                Value::Null
            };
            self.variables.insert(parameter.name.clone(), value);
        }
        self.execute_script_collect(
            &function.parser,
            function.parser.text(function.body),
            host,
            depth,
        )
    }
}
