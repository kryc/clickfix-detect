use super::*;

fn kinds(source: &str) -> Vec<TokenKind> {
    tokenize(source)
        .tokens
        .into_iter()
        .filter(|token| !token.kind.is_trivia())
        .map(|token| token.kind)
        .collect()
}

#[test]
fn tokenizes_variables_parameters_operators_and_delimiters() {
    let source = "$env:TEMP = [Text.Encoding]::UTF8.GetString($bytes) -replace 'x','y'";
    let tokenization = tokenize(source);

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert_eq!(
        kinds(source),
        vec![
            TokenKind::Variable,
            TokenKind::Operator,
            TokenKind::Delimiter(Delimiter::LeftBracket),
            TokenKind::Identifier,
            TokenKind::Delimiter(Delimiter::Dot),
            TokenKind::Identifier,
            TokenKind::Delimiter(Delimiter::RightBracket),
            TokenKind::Operator,
            TokenKind::Identifier,
            TokenKind::Delimiter(Delimiter::Dot),
            TokenKind::Identifier,
            TokenKind::Delimiter(Delimiter::LeftParenthesis),
            TokenKind::Variable,
            TokenKind::Delimiter(Delimiter::RightParenthesis),
            TokenKind::Operator,
            TokenKind::String(StringKind::Literal),
            TokenKind::Delimiter(Delimiter::Comma),
            TokenKind::String(StringKind::Literal),
        ]
    );
}

#[test]
fn keeps_strings_comments_and_line_continuations_atomic() {
    let source = "Write-Output \"a`n#b\" `\r\n  # comment\r\n'x''y'";
    let tokenization = tokenize(source);

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert!(tokenization
        .tokens
        .iter()
        .any(|token| token.kind == TokenKind::LineContinuation));
    assert!(tokenization.tokens.iter().any(|token| {
        token.kind == TokenKind::Comment(CommentKind::Line) && token.text(source) == "# comment"
    }));
    assert!(tokenization.tokens.iter().any(|token| {
        token.kind == TokenKind::String(StringKind::Expandable) && token.text(source) == "\"a`n#b\""
    }));
}

#[test]
fn tokenizes_here_strings_as_single_tokens() {
    let source = "$x = @\"\nline one\n$expanded\n\"@\n$y = @'\nliteral\n'@";
    let tokenization = tokenize(source);
    let here_strings = tokenization
        .tokens
        .iter()
        .filter(|token| matches!(token.kind, TokenKind::HereString(_)))
        .collect::<Vec<_>>();

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert_eq!(here_strings.len(), 2);
    assert_eq!(
        here_strings[0].kind,
        TokenKind::HereString(StringKind::Expandable)
    );
    assert_eq!(
        here_strings[1].kind,
        TokenKind::HereString(StringKind::Literal)
    );
}

#[test]
fn accepts_here_string_header_space_and_trailing_footer_syntax() {
    let source = "$x = @' \nvalue\n'@ | Write-Output";
    let tokenization = tokenize(source);
    let significant = tokenization
        .tokens
        .iter()
        .copied()
        .filter(|token| !token.kind.is_trivia())
        .collect::<Vec<_>>();

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert_eq!(
        significant
            .iter()
            .map(|token| token.kind)
            .collect::<Vec<_>>(),
        [
            TokenKind::Variable,
            TokenKind::Operator,
            TokenKind::HereString(StringKind::Literal),
            TokenKind::Operator,
            TokenKind::Identifier,
        ]
    );
    assert_eq!(significant[2].text(source), "@' \nvalue\n'@");
}

#[test]
fn keeps_nested_subexpressions_inside_expandable_strings() {
    let source = r#""$(if ($true) { "yes" } else { "no" })""#;
    let tokenization = tokenize(source);

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert_eq!(tokenization.tokens.len(), 1);
    assert_eq!(
        tokenization.tokens[0].kind,
        TokenKind::String(StringKind::Expandable)
    );
    assert_eq!(tokenization.tokens[0].text(source), source);
}

#[test]
fn respects_variable_boundaries_and_unicode_names() {
    let source = "$i-- $_-BXor $type::Member $fg$bg $végösszeg $env:PATH";
    let significant = tokenize(source)
        .tokens
        .into_iter()
        .filter(|token| !token.kind.is_trivia())
        .map(|token| (token.kind, token.text(source)))
        .collect::<Vec<_>>();

    assert_eq!(
        significant,
        [
            (TokenKind::Variable, "$i"),
            (TokenKind::Operator, "--"),
            (TokenKind::Variable, "$_"),
            (TokenKind::Operator, "-BXor"),
            (TokenKind::Variable, "$type"),
            (TokenKind::Operator, "::"),
            (TokenKind::Identifier, "Member"),
            (TokenKind::Variable, "$fg"),
            (TokenKind::Variable, "$bg"),
            (TokenKind::Variable, "$végösszeg"),
            (TokenKind::Variable, "$env:PATH"),
        ]
    );
}

#[test]
fn supports_unicode_whitespace_quotes_and_dashes() {
    let source = "$x\u{00a0}=\u{00a0}“value”\nWrite-Output –NoEnumerate 3 – 2";
    let tokenization = tokenize(source);
    let significant = tokenization
        .tokens
        .iter()
        .copied()
        .filter(|token| !token.kind.is_trivia() && token.kind != TokenKind::NewLine)
        .collect::<Vec<_>>();

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert_eq!(
        significant[2].kind,
        TokenKind::String(StringKind::Expandable)
    );
    assert_eq!(significant[4].kind, TokenKind::Parameter);
    assert_eq!(significant[6].kind, TokenKind::Operator);
}

#[test]
fn starts_line_comments_only_at_token_boundaries() {
    let source = "Write-Output value#suffix https://example/payload#fragment # comment";
    let tokenization = tokenize(source);
    let comments = tokenization
        .tokens
        .iter()
        .filter(|token| token.kind == TokenKind::Comment(CommentKind::Line))
        .collect::<Vec<_>>();

    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].text(source), "# comment");
    assert!(tokenization
        .tokens
        .iter()
        .any(|token| token.text(source) == "value#suffix"));
    assert!(tokenization
        .tokens
        .iter()
        .any(|token| token.text(source) == "payload#fragment"));
}

#[test]
fn recognizes_modern_compound_and_stop_parsing_tokens() {
    let source = "${value}?.Name ${items}?[0]\ncmd.exe --% /c echo %PATH% & literal | next";
    let tokenization = tokenize(source);
    let significant = tokenization
        .tokens
        .iter()
        .copied()
        .filter(|token| !token.kind.is_trivia() && token.kind != TokenKind::NewLine)
        .map(|token| (token.kind, token.text(source)))
        .collect::<Vec<_>>();

    assert_eq!(tokenization.diagnostics, Vec::new());
    assert!(significant.contains(&(TokenKind::Operator, "?.")));
    assert!(significant.contains(&(TokenKind::Operator, "?[")));
    assert!(significant.contains(&(TokenKind::Operator, "--%")));
    assert!(significant.contains(&(TokenKind::VerbatimArgument, "/c echo %PATH% & literal ")));
}

#[test]
fn recognizes_current_language_keywords() {
    for keyword in [
        "parallel",
        "sequence",
        "inlinescript",
        "configuration",
        "public",
        "private",
        "static",
        "interface",
    ] {
        assert_eq!(kinds(keyword), [TokenKind::Keyword], "{keyword}");
    }
}

#[test]
fn permits_escaped_closing_braces_in_braced_variables() {
    for source in ["${name`}suffix}", "${name`u{2195}}"] {
        let tokenization = tokenize(source);

        assert!(tokenization.diagnostics.is_empty(), "{source}");
        assert_eq!(tokenization.tokens.len(), 1, "{source}");
        assert_eq!(tokenization.tokens[0].kind, TokenKind::Variable, "{source}");
    }
}

#[test]
fn reports_unterminated_constructs_without_dropping_tokens() {
    let tokenization = tokenize("$x = \"unterminated");

    assert_eq!(tokenization.diagnostics.len(), 1);
    assert!(tokenization
        .tokens
        .iter()
        .any(|token| matches!(token.kind, TokenKind::String(_))));
}

#[test]
fn recognizes_numeric_forms_and_redirections() {
    let source = "0x41 0b1010 1.5e2 10kb 2>&1 *>>";
    assert_eq!(
        kinds(source),
        vec![
            TokenKind::Number(NumberKind::Integer),
            TokenKind::Number(NumberKind::Integer),
            TokenKind::Number(NumberKind::Real),
            TokenKind::Number(NumberKind::Integer),
            TokenKind::Operator,
            TokenKind::Operator,
        ]
    );
}

#[test]
fn reports_incomplete_numeric_literals() {
    let tokenization = tokenize("0x 0b 1e+");

    assert_eq!(tokenization.diagnostics.len(), 3);
    assert!(tokenization
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("hexadecimal")));
    assert!(tokenization
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("binary")));
    assert!(tokenization
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.message.contains("exponent")));
}

#[test]
fn reports_mismatched_delimiters_as_structural() {
    let tokenization = tokenize("($value]");

    assert_eq!(tokenization.diagnostics.len(), 1);
    assert_eq!(tokenization.diagnostics[0].kind, DiagnosticKind::Structural);
    assert!(tokenization.diagnostics[0]
        .message
        .contains("mismatched delimiter"));
}

#[test]
fn keeps_hyphenated_command_names_distinct_from_parameters() {
    let source = "Invoke-WebRequest -Uri https://example.invalid";
    let significant = tokenize(source)
        .tokens
        .into_iter()
        .filter(|token| !token.kind.is_trivia())
        .collect::<Vec<_>>();

    assert_eq!(significant[0].kind, TokenKind::Identifier);
    assert_eq!(significant[0].text(source), "Invoke-WebRequest");
    assert_eq!(significant[1].kind, TokenKind::Parameter);
    assert_eq!(significant[1].text(source), "-Uri");
}
