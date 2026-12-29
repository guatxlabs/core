//! LOGIQUE BOOLÉENNE des filtres : `OR`/`AND`/`NOT`/parenthèses.

/// UNE CLAUSE COMMENCE ICI : `champ <op>` ou `champ [not] in (`, précédé ou non de `not` et de parenthèses.
/// C'est ce qui distingue le connecteur de `where a=1 or b=2` du mot « or » de `where titre = noir or blanc`.
fn starts_clause(rest: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"^(?i)\s*(?:\(\s*|not\s+|not\()*[A-Za-z_][A-Za-z0-9_.-]*\s*(?:[=<>]|!=|(?:not\s+)?in\s*\()").unwrap()
    })
    .is_match(rest)
}

/// Un connecteur de `where` : sa position (octets), sa longueur.
struct Connector {
    at: usize,
    len: usize,
    or: bool,
}

/// Les connecteurs `or`/`and` (toute casse) HORS GUILLEMETS de `expr` qui sont suivis d'une clause.
fn connectors(expr: &str) -> Vec<Connector> {
    let mut out = Vec::new();
    let mut inq = false;
    let mut prev = ' ';
    for (i, c) in expr.char_indices() {
        if c == '"' {
            inq = !inq;
        } else if !inq {
            let edge = prev.is_whitespace() || matches!(prev, ')' | '"');
            for (word, or) in [("or", true), ("and", false)] {
                if edge && expr.get(i..i + word.len()).is_some_and(|w| w.eq_ignore_ascii_case(word)) {
                    let rest = &expr[i + word.len()..];
                    if rest.starts_with(|n: char| n.is_whitespace() || n == '(') && starts_clause(rest) {
                        out.push(Connector { at: i, len: word.len(), or });
                    }
                }
            }
        }
        prev = c;
    }
    out
}

/// REFUS d'un connecteur que `where` ne lit pas. `where` lit UNE comparaison : `where a=1 or b=2` comparait
/// `a` au texte « 1 or b=2 » et rendait zéro ligne, sans rien dire.
pub(crate) fn refuse_where_connector(expr: &str) -> Result<(), String> {
    match connectors(expr).first() {
        None => Ok(()),
        Some(c) => Err(format!(
            "where : connecteur non lu : « {} » (`where` lit une seule comparaison ; {} ; pour comparer à ce texte tel quel, mettez la valeur entre guillemets)",
            &expr[c.at..c.at + c.len],
            if c.or {
                "pour une alternative : `champ in (a, b)` ou `champ =~ \"a|b\"`"
            } else {
                "pour deux conditions : enchaînez deux étapes, `where a=1 | where b=2`"
            }
        )),
    }
}
