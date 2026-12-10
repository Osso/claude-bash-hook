use super::*;

pub(super) fn analyze_reserved_access(
    function: Node<'_>,
    arguments: &[Node<'_>],
    source: &[u8],
) -> Option<PermissionResult> {
    let path = dotted_path(function, source)?;
    if !matches!(path.as_slice(), [name] if matches!(name.as_str(), "getattr" | "setattr" | "delattr"))
    {
        return None;
    }
    let root = arguments
        .first()
        .and_then(|argument| root_name(*argument, source))?;
    RESERVED_ROOTS
        .contains(&root.as_str())
        .then(|| ask(format!("dynamic Pyrun helper access on {}", root)))
}

pub(super) fn analyze_assignment(
    node: Node<'_>,
    source: &[u8],
    state: &mut ScopeState,
) -> Option<PermissionResult> {
    let target = node.child_by_field_name("left")?;
    let Some(name) = identifier_name(target, source) else {
        return root_name(target, source)
            .filter(|root| RESERVED_ROOTS.contains(&root.as_str()))
            .map(|root| ask(format!("Pyrun helper rebinding on {}", root)));
    };
    if RESERVED_ROOTS.contains(&name.as_str()) {
        return analyze_reserved_assignment(node, source, state, &name);
    }

    let is_first_assignment = state.assigned_names.insert(name.clone());
    clear_known_argument(state, &name);
    record_known_assignment(node, source, state, name, is_first_assignment);
    assignment_alias_result(node, source)
}

pub(super) fn analyze_reserved_assignment(
    node: Node<'_>,
    source: &[u8],
    state: &mut ScopeState,
    name: &str,
) -> Option<PermissionResult> {
    match name {
        "obj" if is_safe_obj_shadow_assignment(node, source) => {
            state.obj_shadowed = true;
            None
        }
        "obj" => {
            state.obj_shadowed = false;
            Some(ask("Pyrun helper rebinding on obj".to_string()))
        }
        "text" if is_proven_text_assignment(node, source, state) => {
            state.local_text_is_string = true;
            None
        }
        "text" => {
            state.local_text_is_string = false;
            Some(ask("Pyrun helper rebinding on text".to_string()))
        }
        _ => Some(ask(format!("Pyrun helper rebinding on {}", name))),
    }
}

pub(super) fn record_known_assignment(
    node: Node<'_>,
    source: &[u8],
    state: &mut ScopeState,
    name: String,
    is_first_assignment: bool,
) {
    if is_first_assignment
        && let Some(collection) = known_argument_collection_from_assignment(node, source)
    {
        state
            .known_argument_collections
            .insert(name.clone(), collection);
    }
    if let Some(argument) = known_argument_from_assignment(node, source, state) {
        state.known_arguments.insert(name, argument);
    }
}

pub(super) fn identifier_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    (node.kind() == "identifier")
        .then(|| node.utf8_text(source).ok().map(str::to_string))
        .flatten()
}

pub(super) fn known_argument_collection_from_assignment(
    node: Node<'_>,
    source: &[u8],
) -> Option<Vec<Vec<KnownArgument>>> {
    if node.kind() != "assignment" {
        return None;
    }
    literal_argument_lists(node.child_by_field_name("right")?, source)
}

pub(super) fn known_argument_from_assignment(
    node: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> Option<KnownArgument> {
    if node.kind() != "assignment" {
        return None;
    }
    let value = node.child_by_field_name("right")?;
    if let Some(literal) = literal_string(value, source) {
        return Some(KnownArgument::Literal(literal));
    }
    is_kubernetes_resource_name_expression(value, source, state)
        .then_some(KnownArgument::KubernetesResourceName)
}

pub(super) fn assignment_alias_result(node: Node<'_>, source: &[u8]) -> Option<PermissionResult> {
    let value = node.child_by_field_name("right")?;
    if value.kind() == "call" {
        return None;
    }
    let path = dotted_path(value, source)?;
    let root = path.first()?;
    RESERVED_ROOTS
        .contains(&root.as_str())
        .then(|| ask(format!("Pyrun helper alias {}", path.join("."))))
}

pub(super) fn is_safe_obj_shadow_assignment(node: Node<'_>, source: &[u8]) -> bool {
    let Some(value) = node.child_by_field_name("right") else {
        return false;
    };
    let Some(function) = value.child_by_field_name("function") else {
        return false;
    };
    dotted_path(function, source)
        .is_some_and(|path| path == ["json".to_string(), "loads".to_string()])
}

pub(super) fn is_proven_text_assignment(node: Node<'_>, source: &[u8], state: &ScopeState) -> bool {
    if node.kind() != "assignment" {
        return false;
    }
    node.child_by_field_name("right")
        .is_some_and(|value| is_proven_string_expression(value, source, state))
}

pub(super) fn is_safe_local_text_call(call: Node<'_>, source: &[u8], state: &ScopeState) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(receiver) = function.child_by_field_name("object") else {
        return false;
    };
    if !is_proven_string_expression(receiver, source, state) {
        return false;
    }
    let arguments = call_arguments(call);
    match attribute_name(function, source).as_deref() {
        Some("strip") => arguments.is_empty(),
        Some("endswith") => {
            matches!(arguments.as_slice(), [argument] if literal_string(*argument, source).is_some())
        }
        _ => false,
    }
}

pub(super) fn is_proven_string_expression(
    node: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> bool {
    if literal_string(node, source).is_some() {
        return true;
    }
    if identifier_name(node, source).as_deref() == Some("text") {
        return state.local_text_is_string;
    }
    is_string_transform_call(node, source, state)
}

pub(super) fn is_string_transform_call(call: Node<'_>, source: &[u8], state: &ScopeState) -> bool {
    if call.kind() != "call" {
        return false;
    }
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(receiver) = function.child_by_field_name("object") else {
        return false;
    };
    if !is_proven_string_expression(receiver, source, state) {
        return false;
    }
    let arguments = call_arguments(call);
    match attribute_name(function, source).as_deref() {
        Some("join") => arguments.len() == 1,
        Some("strip") => arguments.is_empty(),
        _ => false,
    }
}

pub(super) fn is_command_stdout_strip_call(
    function: Node<'_>,
    arguments: &[Node<'_>],
    source: &[u8],
) -> bool {
    if !arguments.is_empty() {
        return false;
    }
    let Some(call) = function.parent() else {
        return false;
    };
    same_node(call.child_by_field_name("function"), Some(function))
        && command_stdout_strip_source(call, source).is_some()
}

pub(super) fn is_kubernetes_resource_name_expression(
    value: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> bool {
    let Some(command_call) = command_stdout_strip_source(value, source) else {
        return false;
    };
    let Some(function) = command_call.child_by_field_name("function") else {
        return false;
    };
    let Some(path) = dotted_path(function, source) else {
        return false;
    };
    if !matches!(path.as_slice(), [root, command] if root == "cli" && command == "kubectl") {
        return false;
    }

    let arguments = call_arguments(command_call);
    let Some(arguments) = resolve_known_arguments(&arguments, source, state) else {
        return false;
    };
    let Some(arguments) = literal_known_arguments(&arguments) else {
        return false;
    };
    is_kubernetes_resource_name_query(&arguments)
}

pub(super) fn command_stdout_strip_source<'a>(call: Node<'a>, source: &[u8]) -> Option<Node<'a>> {
    let stdout = zero_argument_method_receiver(call, "strip", source)?;
    let run_call = attribute_receiver(stdout, "stdout", source)?;
    let capture_call = zero_argument_method_receiver(run_call, "run", source)?;
    zero_argument_method_receiver(capture_call, "capture", source)
}

pub(super) fn zero_argument_method_receiver<'a>(
    call: Node<'a>,
    method: &str,
    source: &[u8],
) -> Option<Node<'a>> {
    if call.kind() != "call" || !call_arguments(call).is_empty() {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if attribute_name(function, source).as_deref() != Some(method) {
        return None;
    }
    function.child_by_field_name("object")
}

pub(super) fn attribute_receiver<'a>(
    attribute: Node<'a>,
    name: &str,
    source: &[u8],
) -> Option<Node<'a>> {
    if attribute.kind() != "attribute" || attribute_name(attribute, source).as_deref() != Some(name)
    {
        return None;
    }
    attribute.child_by_field_name("object")
}

pub(super) fn is_kubernetes_resource_name_query(arguments: &[String]) -> bool {
    let is_get_pods = matches!(
        (
            arguments.first().map(String::as_str),
            arguments.get(1).map(String::as_str)
        ),
        (Some("get"), Some("pod" | "pods"))
    );
    is_get_pods && requests_kubernetes_name_jsonpath(arguments)
}

pub(super) fn requests_kubernetes_name_jsonpath(arguments: &[String]) -> bool {
    arguments.windows(2).any(|pair| {
        matches!(pair[0].as_str(), "-o" | "--output") && is_kubernetes_name_jsonpath(&pair[1])
    }) || arguments.iter().any(|argument| {
        argument
            .strip_prefix("--output=")
            .is_some_and(is_kubernetes_name_jsonpath)
    })
}

pub(super) fn is_kubernetes_name_jsonpath(value: &str) -> bool {
    value == KUBERNETES_NAME_JSONPATH
}

pub(super) fn builder_cwd_after_call(
    call: Node<'_>,
    source: &[u8],
    session_cwd: Option<&str>,
    state: &ScopeState,
) -> Result<Option<String>, CommandCwdError> {
    let mut current = call;
    let mut cwd = None;
    loop {
        let Some(attribute) = current.parent() else {
            break;
        };
        if attribute.kind() != "attribute"
            || !same_node(attribute.child_by_field_name("object"), Some(current))
        {
            break;
        }
        let Some(builder_call) = attribute.parent() else {
            break;
        };
        if builder_call.kind() != "call"
            || !same_node(
                builder_call.child_by_field_name("function"),
                Some(attribute),
            )
        {
            break;
        }
        let method = attribute_name(attribute, source).unwrap_or_default();
        if BUILDER_CWD_METHODS.contains(&method.as_str()) {
            cwd = Some(builder_cwd_argument(
                builder_call,
                &method,
                source,
                session_cwd,
                state,
            )?);
        }
        current = builder_call;
    }
    Ok(cwd)
}

pub(super) fn builder_cwd_argument(
    call: Node<'_>,
    method: &str,
    source: &[u8],
    session_cwd: Option<&str>,
    state: &ScopeState,
) -> Result<String, CommandCwdError> {
    let arguments = call_arguments(call);
    if arguments.len() != 1 {
        return Err(CommandCwdError::Invalid(format!(
            "Pyrun command {} requires exactly one cwd argument",
            method
        )));
    }
    let path =
        first_static_string_argument(&arguments, source, state).ok_or(CommandCwdError::Dynamic)?;
    path::resolve_path(&path, session_cwd, None).ok_or_else(|| {
        CommandCwdError::Invalid(format!("Pyrun command {} cwd cannot be resolved", method))
    })
}

pub(super) fn same_node(left: Option<Node<'_>>, right: Option<Node<'_>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            left.start_byte() == right.start_byte() && left.end_byte() == right.end_byte()
        }
        _ => false,
    }
}

pub(super) fn call_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    arguments.named_children(&mut cursor).collect()
}

pub(super) fn first_literal_argument(arguments: &[Node<'_>], source: &[u8]) -> Option<String> {
    arguments
        .first()
        .and_then(|argument| literal_string(*argument, source))
}

pub(super) fn first_static_string_argument(
    arguments: &[Node<'_>],
    source: &[u8],
    state: &ScopeState,
) -> Option<String> {
    let [argument] = arguments else {
        return None;
    };
    resolve_static_string(*argument, source, state)
}

pub(super) fn resolve_command_arguments(
    program: &str,
    arguments: &[Node<'_>],
    source: &[u8],
    state: &ScopeState,
) -> Option<Vec<String>> {
    let arguments = resolve_known_arguments(arguments, source, state)?;
    if let Some(literals) = literal_known_arguments(&arguments) {
        return Some(literals);
    }
    allows_kubernetes_resource_arguments(program, &arguments)
        .then(|| materialize_known_arguments(arguments))
}

pub(super) fn resolve_known_arguments(
    arguments: &[Node<'_>],
    source: &[u8],
    state: &ScopeState,
) -> Option<Vec<KnownArgument>> {
    if arguments.len() == 1 && arguments[0].kind() == "list_splat" {
        return resolve_known_argument_splat(arguments[0], source, state);
    }
    arguments
        .iter()
        .map(|argument| resolve_known_argument(*argument, source, state))
        .collect()
}

pub(super) fn resolve_known_argument_splat(
    splat: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> Option<Vec<KnownArgument>> {
    let mut cursor = splat.walk();
    let value = splat.named_children(&mut cursor).next()?;
    let name = identifier_name(value, source)?;
    state.known_argument_lists.get(&name).cloned()
}

pub(super) fn resolve_static_string(
    argument: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> Option<String> {
    match resolve_known_argument(argument, source, state)? {
        KnownArgument::Literal(program) => Some(program),
        KnownArgument::KubernetesResourceName => None,
    }
}

pub(super) fn resolve_known_argument(
    argument: Node<'_>,
    source: &[u8],
    state: &ScopeState,
) -> Option<KnownArgument> {
    if let Some(literal) = literal_string(argument, source) {
        return Some(KnownArgument::Literal(literal));
    }
    let name = identifier_name(argument, source)?;
    state.known_arguments.get(&name).cloned()
}

pub(super) fn literal_known_arguments(arguments: &[KnownArgument]) -> Option<Vec<String>> {
    arguments
        .iter()
        .map(|argument| match argument {
            KnownArgument::Literal(value) => Some(value.clone()),
            KnownArgument::KubernetesResourceName => None,
        })
        .collect()
}

pub(super) fn allows_kubernetes_resource_arguments(
    program: &str,
    arguments: &[KnownArgument],
) -> bool {
    let command = program.rsplit('/').next().unwrap_or(program);
    let Some(KnownArgument::Literal(subcommand)) = arguments.first() else {
        return false;
    };
    command == "kubectl"
        && matches!(subcommand.as_str(), "logs" | "top")
        && arguments
            .iter()
            .any(|argument| matches!(argument, KnownArgument::KubernetesResourceName))
}

pub(super) fn materialize_known_arguments(arguments: Vec<KnownArgument>) -> Vec<String> {
    arguments
        .into_iter()
        .map(|argument| match argument {
            KnownArgument::Literal(value) => value,
            KnownArgument::KubernetesResourceName => KUBERNETES_RESOURCE_PLACEHOLDER.to_string(),
        })
        .collect()
}

pub(super) fn literal_string(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let text = node.utf8_text(source).ok()?.trim();
    decode_python_string_body(plain_python_string_body(text)?)
}

pub(super) fn plain_python_string_body(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let quote = *bytes.first()?;
    if bytes.len() < 2 || !matches!(quote, b'\'' | b'"') {
        return None;
    }
    if bytes.last().copied() != Some(quote) {
        return None;
    }
    if bytes.get(1) == Some(&quote) && bytes.get(2) == Some(&quote) {
        return None;
    }
    Some(&text[1..text.len() - 1])
}

pub(super) fn decode_python_string_body(raw: &str) -> Option<String> {
    if !raw.contains('\\') {
        return Some(raw.to_string());
    }
    let mut output = String::with_capacity(raw.len());
    let mut characters = raw.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\\' {
            decode_python_escape(&mut characters, &mut output)?;
        } else {
            output.push(character);
        }
    }
    Some(output)
}

pub(super) fn decode_python_escape(
    characters: &mut std::iter::Peekable<std::str::Chars<'_>>,
    output: &mut String,
) -> Option<()> {
    match characters.next()? {
        '\\' => output.push('\\'),
        '\'' => output.push('\''),
        '"' => output.push('"'),
        'a' => output.push('\u{0007}'),
        'b' => output.push('\u{0008}'),
        'f' => output.push('\u{000c}'),
        'n' => output.push('\n'),
        'r' => output.push('\r'),
        't' => output.push('\t'),
        'v' => output.push('\u{000b}'),
        '\n' => {}
        '\r' if characters.next() == Some('\n') => {}
        _ => return None,
    }
    Some(())
}

pub(super) fn dotted_path(node: Node<'_>, source: &[u8]) -> Option<Vec<String>> {
    match node.kind() {
        "identifier" => Some(vec![node.utf8_text(source).ok()?.to_string()]),
        "attribute" => {
            let mut path = dotted_path(node.child_by_field_name("object")?, source)?;
            path.push(
                node.child_by_field_name("attribute")?
                    .utf8_text(source)
                    .ok()?
                    .to_string(),
            );
            Some(path)
        }
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            dotted_path(node.named_children(&mut cursor).next()?, source)
        }
        _ => None,
    }
}

pub(super) fn root_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" => Some(node.utf8_text(source).ok()?.to_string()),
        "attribute" | "subscript" | "parenthesized_expression" => {
            let child = match node.kind() {
                "attribute" => node.child_by_field_name("object"),
                "subscript" => node.child_by_field_name("value"),
                _ => {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor).next()
                }
            }?;
            root_name(child, source)
        }
        "call" => root_name(node.child_by_field_name("function")?, source),
        _ => None,
    }
}

pub(super) fn attribute_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    (node.kind() == "attribute")
        .then(|| node.child_by_field_name("attribute"))
        .flatten()
        .and_then(|attribute| attribute.utf8_text(source).ok())
        .map(str::to_string)
}
