//! LOGIQUE BOOLÉENNE des filtres : `OR`/`AND`/`NOT`/parenthèses.
//!
//! Dans `search` et `where`, lue seulement si le `Schema` le demande (`with_boolean_filters`) ; sinon refusée,
//! jamais jetée. La priorité entre ET et OU ne se devine pas : au même niveau, il faut des parenthèses.

use super::*;

/// UNE CLAUSE COMMENCE ICI : `champ <op>` ou `champ [not] in (`, précédé ou non de `not` et de parenthèses.
/// C'est ce qui distingue le connecteur de `where a=1 or b=2` du mot « or » de `where titre = noir or blanc`.
fn starts_clause(rest: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"^(?i)\s*(?:\(\s*|not\s+|not\()*[A-Za-z_][A-Za-z0-9_.-]*\s*(?:[=<>]|!=|(?:not\s+)?in\s*\()").unwrap()
    })
    .is_match(rest)
}

/// Un connecteur de `where` : sa position (octets), sa longueur, la profondeur de parenthèses où il est écrit.
struct Connector {
    at: usize,
    len: usize,
    or: bool,
    depth: usize,
}

/// Les connecteurs `or`/`and` (toute casse) HORS GUILLEMETS de `expr` qui sont suivis d'une clause.
fn connectors(expr: &str) -> Vec<Connector> {
    let mut out = Vec::new();
    let (mut inq, mut depth) = (false, 0usize);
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
                        out.push(Connector { at: i, len: word.len(), or, depth });
                    }
                }
            }
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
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

// ---------------------------------------------------------------------------------------------
// PORTÉE DE LECTURE — les deux lectures étendues du langage, posées par le `Schema`.
//
// Même mécanique que `MASK_SCOPE` : un thread-local installé au depth 0 de `compile_depth`, parce que la
// question « ce nom de champ est-il lisible ? » se pose dans une quinzaine de fonctions libres. Défaut :
// tout éteint -> chaque requête rend le SQL, ou le refus, d'avant ces options.
// ---------------------------------------------------------------------------------------------

/// Ce que la compilation en cours sait lire en plus du langage de base.
#[derive(Clone, Copy, Default)]
pub(crate) struct Reading {
    /// `Schema::with_boolean_filters`.
    pub(crate) boolean: bool,
    /// `Schema::with_hyphenated_fields`.
    pub(crate) hyphen: bool,
}

thread_local! {
    static READING: std::cell::Cell<Reading> = const { std::cell::Cell::new(Reading { boolean: false, hyphen: false }) };
}

pub(crate) fn reading() -> Reading {
    READING.with(|c| c.get())
}

/// Garde RAII : installe la portée pour UNE compilation, restaure la précédente au Drop (erreur comprise).
pub(crate) struct ReadingGuard(Reading);
impl ReadingGuard {
    pub(crate) fn enter(r: Reading) -> Self {
        ReadingGuard(READING.with(|c| c.replace(r)))
    }
}
impl Drop for ReadingGuard {
    fn drop(&mut self) {
        READING.with(|c| c.set(self.0));
    }
}

/// Profondeur maximale de parenthèses et de `NOT` empilés (la lecture est récursive).
const MAX_NESTING: usize = 32;

fn too_deep(stage: &str) -> String {
    format!("{stage} : parenthèses ou négations trop imbriquées (maximum {MAX_NESTING})")
}

/// `ET` ET `OU` AU MÊME NIVEAU SE REFUSENT. Les langages de recherche ne s'accordent pas sur la priorité
/// (`a b OR c` vaut `a ET (b OU c)` pour les uns, `(a ET b) OU c` pour les autres) : choisir en silence
/// rendrait à certains lecteurs autre chose que ce qu'ils ont écrit.
fn mixed(stage: &str) -> String {
    format!("{stage} : ET et OU au même niveau, sans parenthèses : écrivez `(a OR b) c` ou `a OR (b c)` selon ce qui est voulu (deux termes côte à côte sont reliés par ET)")
}

/// NÉGATION EXACTE : toute ligne que `cond` ne retient pas, y compris celle où le champ est ABSENT. Un
/// `NOT (cond)` SQL vaut NULL sur un champ absent et perdrait la ligne : `NOT user=bob` cacherait les
/// événements sans utilisateur. La forme `CASE` est la même dans les trois dialectes.
fn negate(cond: &str) -> String {
    format!("(CASE WHEN {cond} THEN 0 ELSE 1 END = 1)")
}

// ---------------------------------------------------------------------------------------------
// ÉTAPE `where`.
// ---------------------------------------------------------------------------------------------

/// Condition d'une étape `where` : l'arbre booléen si l'option est posée, une seule comparaison sinon.
/// `leaf` compile UNE comparaison.
pub(crate) fn where_condition(expr: &str, leaf: &dyn Fn(&str) -> Result<String, String>) -> Result<String, String> {
    if !reading().boolean {
        refuse_where_connector(expr)?;
        return leaf(expr);
    }
    where_tree(expr, leaf, 0)
}

fn where_tree(expr: &str, leaf: &dyn Fn(&str) -> Result<String, String>, nesting: usize) -> Result<String, String> {
    if nesting > MAX_NESTING {
        return Err(too_deep("where"));
    }
    let expr = expr.trim();
    let all = connectors(expr);
    let top: Vec<&Connector> = all.iter().filter(|c| c.depth == 0).collect();
    if let Some(first) = top.first() {
        if top.iter().any(|c| c.or != first.or) {
            return Err(mixed("where"));
        }
        let (mut conds, mut from) = (Vec::new(), 0usize);
        for c in &top {
            conds.push(where_tree(&expr[from..c.at], leaf, nesting + 1)?);
            from = c.at + c.len;
        }
        conds.push(where_tree(&expr[from..], leaf, nesting + 1)?);
        return Ok(format!("({})", conds.join(if first.or { " OR " } else { " AND " })));
    }
    if expr.get(..3).is_some_and(|w| w.eq_ignore_ascii_case("not")) {
        let rest = &expr[3..];
        if rest.starts_with(|c: char| c.is_whitespace() || c == '(') && starts_clause(rest) {
            return Ok(negate(&where_tree(rest, leaf, nesting + 1)?));
        }
    }
    if let Some(inner) = whole_group(expr) {
        return where_tree(inner, leaf, nesting + 1);
    }
    // Un connecteur reste, sous une parenthèse que rien ne ferme (motif non guillemeté) : la comparaison
    // l'avalerait dans sa valeur.
    if !all.is_empty() {
        return Err(format!("where : parenthèse non fermée dans « {expr} » (un motif qui porte des parenthèses se met entre guillemets)"));
    }
    leaf(expr)
}

/// L'intérieur de `expr` si sa première parenthèse, ouverte en tête, se ferme sur son dernier caractère.
fn whole_group(expr: &str) -> Option<&str> {
    if !expr.starts_with('(') {
        return None;
    }
    let (mut inq, mut depth) = (false, 0usize);
    for (i, c) in expr.char_indices() {
        match c {
            '"' => inq = !inq,
            _ if inq => {}
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (i + 1 == expr.len()).then(|| &expr[1..i]);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// FILTRE DE BASE (`search …`).
// ---------------------------------------------------------------------------------------------

/// Un filtre de base, lu.
enum Node {
    /// `*` : toutes les lignes.
    All,
    /// Une condition SQL, qui est un ATOME (elle se joint par AND/OR sans parenthèses de plus).
    Cond(String),
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
}

impl Node {
    /// Les conditions à joindre par AND ; aucune = toutes les lignes.
    fn conjuncts(self) -> Vec<String> {
        match self {
            Node::And(v) => v.into_iter().flat_map(Node::conjuncts).collect(),
            Node::All => Vec::new(),
            Node::Cond(c) => vec![c],
            Node::Or(v) => {
                let alts: Vec<String> = v.into_iter().map(Node::atom).collect();
                vec![format!("({})", alts.join(" OR "))]
            }
            Node::Not(n) => vec![negate(&n.atom())],
        }
    }

    fn atom(self) -> String {
        let mut c = self.conjuncts();
        match c.len() {
            0 => "1=1".to_string(),
            1 => c.remove(0),
            _ => format!("({})", c.join(" AND ")),
        }
    }
}

enum Lex {
    Open,
    Close,
    Or,
    And,
    Not,
    Term(Node),
}

/// Marque la place d'une clause `in (…)` déjà compilée (`\u{1}<rang>\u{1}`) : ses virgules, ses blancs et
/// ses parenthèses ne sont pas ceux du filtre. Un filtre qui contient déjà ce caractère garde la lecture
/// de base.
const MARK: char = '\u{1}';

/// LIT UN FILTRE DE BASE AVEC `OR`, `AND`, `NOT` ET PARENTHÈSES. `None` : le filtre n'en contient aucun, et
/// l'appelant garde la lecture de base (même SQL, à l'octet).
///
/// CE QUI EST UN OPÉRATEUR : le mot NU, en MAJUSCULES (`"OR"` cherche le mot ; `or` est un terme libre, sauf
/// devant une clause, où il est refusé avec la forme à écrire). CE QUI GROUPE : une `(` en tête de jeton, une
/// `)` de queue que rien n'ouvre dans le jeton. Une paire fermée dans son jeton reste du texte (`sleep(5)`,
/// `url=~(a|b)`), comme dans la lecture de base. La valeur d'un opérateur espacé (`host = (x`) aussi.
pub(crate) fn search_tree(src: &str, base: &BaseDef, d: &dyn Dialect, ko_depth: u32) -> Result<Option<Vec<String>>, String> {
    if src.contains(MARK) {
        return Ok(None);
    }
    let kw = base.keyword.as_str();
    let spaced = space_operators(src);
    let mut conds: Vec<String> = Vec::new();
    let mut err: Option<String> = None;
    let text = in_clauses_replace(&spaced, |c| {
        if err.is_some() {
            return " ".to_string();
        }
        match soql_in_clause(&c, &spaced, base, d) {
            Ok(None) => c.text().to_string(),
            Ok(Some(_)) if c.field().is_ok_and(|f| matches!(f, "OR" | "AND" | "NOT")) => {
                err = Some(dangling(kw, c.text()));
                " ".to_string()
            }
            Ok(Some(cond)) => {
                conds.push(cond);
                format!("{} {MARK}{}{MARK} ", c.grouping(), conds.len() - 1)
            }
            Err(e) => {
                err = Some(e);
                " ".to_string()
            }
        }
    });
    if let Some(e) = err {
        return Err(e);
    }

    let mut lex: Vec<Lex> = Vec::new();
    let mut run: Vec<SoqlTok> = Vec::new(); // jetons côte à côte, recollés ensemble (`host = a`)
    let flush = |run: &mut Vec<SoqlTok>, lex: &mut Vec<Lex>| -> Result<(), String> {
        for tk in soql_glue_spaced_ops(std::mem::take(run)) {
            let node = match soql_term(&tk, &text, base, d, ko_depth)? {
                Some(cond) => Node::Cond(cond),
                None => Node::All,
            };
            lex.push(Lex::Term(node));
        }
        Ok(())
    };
    let mut structured = false;
    for tk in soql_tokenize_marked(&text) {
        let (mut beg, mut end) = (tk.beg, tk.end);
        let value = run.last().is_some_and(|p| p.text.ends_with(is_op_char)); // `host =` attend sa valeur
        if text[beg..end].starts_with(MARK) {
            if value {
                return Err(format!("{kw} : opérateur sans valeur : « {} »", run.last().map(|p| p.text.as_str()).unwrap_or("")));
            }
            flush(&mut run, &mut lex)?;
            let rank: usize = text[beg..end].trim_matches(MARK).parse().map_err(|_| dangling(kw, "in"))?;
            lex.push(Lex::Term(Node::Cond(conds[rank].clone())));
            continue;
        }
        if !value {
            while text[beg..end].starts_with('(') {
                flush(&mut run, &mut lex)?;
                lex.push(Lex::Open);
                structured = true;
                beg += 1;
            }
        }
        let closing = trailing_closers(&text[beg..end])
            .ok_or_else(|| format!("{kw} : parenthèse mal placée : « {} » (pour chercher ce texte tel quel, mettez-le entre guillemets)", text[tk.beg..tk.end].replace('"', "")))?;
        end -= closing;
        let word = &text[beg..end];
        let op = match word {
            _ if value => None,
            "OR" => Some(Lex::Or),
            "AND" => Some(Lex::And),
            "NOT" => Some(Lex::Not),
            _ => None,
        };
        if let Some(op) = op {
            flush(&mut run, &mut lex)?;
            lex.push(op);
            structured = true;
        } else {
            if !value && matches!(word, "or" | "and") && (starts_clause(&text[tk.end..]) || text[tk.end..].trim_start().starts_with(MARK)) {
                return Err(format!(
                    "{kw} : « {word} » en minuscules est un mot cherché, pas un opérateur : écrivez `{}` (pour chercher le mot, mettez-le entre guillemets : \"{word}\")",
                    word.to_uppercase()
                ));
            }
            // Le reste du jeton, relu seul : même texte, même état de guillemets, bornes remises en place.
            for mut t in soql_tokenize_marked(word) {
                t.beg += beg;
                t.end += beg;
                run.push(t);
            }
        }
        for _ in 0..closing {
            flush(&mut run, &mut lex)?;
            lex.push(Lex::Close);
            structured = true;
        }
    }
    if !structured {
        return Ok(None);
    }
    flush(&mut run, &mut lex)?;
    let mut it = lex.into_iter().peekable();
    let tree = sequence(&mut it, kw, 0)?;
    match it.next() {
        None => Ok(Some(tree.conjuncts())),
        Some(_) => Err(format!("{kw} : parenthèse fermante sans ouvrante (un motif qui porte des parenthèses se met entre guillemets)")),
    }
}

fn dangling(kw: &str, op: &str) -> String {
    format!("{kw} : opérateur sans terme : « {op} » (`OR` et `AND` relient deux termes, `NOT` en précède un ; pour chercher le mot, mettez-le entre guillemets)")
}

type Lexed = std::iter::Peekable<std::vec::IntoIter<Lex>>;

/// Une suite de termes jusqu'à la parenthèse fermante (non consommée) ou la fin.
fn sequence(it: &mut Lexed, kw: &str, nesting: usize) -> Result<Node, String> {
    let mut items = vec![term(it, kw, nesting)?];
    let mut or: Option<bool> = None;
    loop {
        let this_or = match it.peek() {
            None | Some(Lex::Close) => break,
            Some(Lex::Or) => {
                it.next();
                true
            }
            Some(Lex::And) => {
                it.next();
                false
            }
            Some(_) => false, // côte à côte : ET
        };
        if or.is_some_and(|o| o != this_or) {
            return Err(mixed(kw));
        }
        or = Some(this_or);
        items.push(term(it, kw, nesting)?);
    }
    Ok(match or {
        None => items.remove(0),
        Some(true) => Node::Or(items),
        Some(false) => Node::And(items),
    })
}

fn term(it: &mut Lexed, kw: &str, nesting: usize) -> Result<Node, String> {
    if nesting > MAX_NESTING {
        return Err(too_deep(kw));
    }
    match it.next() {
        Some(Lex::Term(n)) => Ok(n),
        Some(Lex::Not) => Ok(Node::Not(Box::new(term(it, kw, nesting + 1)?))),
        Some(Lex::Open) => {
            let n = sequence(it, kw, nesting + 1)?;
            match it.next() {
                Some(Lex::Close) => Ok(n),
                _ => Err(format!("{kw} : parenthèse non fermée")),
            }
        }
        Some(Lex::Or) => Err(dangling(kw, "OR")),
        Some(Lex::And) => Err(dangling(kw, "AND")),
        Some(Lex::Close) => Err(format!("{kw} : parenthèse fermante inattendue (groupe vide, ou opérateur sans terme)")),
        None => Err(format!("{kw} : un terme est attendu en fin de filtre (parenthèse ouverte, ou opérateur sans terme)")),
    }
}

/// Le nombre de `)` de queue que rien n'ouvre dans `raw` (hors guillemets) ; `None` si l'une d'elles est
/// suivie d'autre chose.
fn trailing_closers(raw: &str) -> Option<usize> {
    let (mut inq, mut depth, mut closers) = (false, 0usize, 0usize);
    for c in raw.chars() {
        if closers > 0 && c != ')' {
            return None;
        }
        match c {
            '"' => inq = !inq,
            _ if inq => {}
            '(' => depth += 1,
            ')' if depth == 0 => closers += 1,
            ')' => depth -= 1,
            _ => {}
        }
    }
    Some(closers)
}

/// `NOT(a)` se lit `NOT (a)` : un blanc est inséré entre un opérateur nu et la parenthèse qui le suit.
fn space_operators(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let (mut inq, mut word) = (false, 0usize); // `word` : début du mot courant, `(` de tête exclues
    for (i, c) in src.char_indices() {
        if c == '"' {
            inq = !inq;
        } else if !inq {
            if c == '(' && matches!(&src[word..i], "OR" | "AND" | "NOT") {
                out.push(' ');
            }
            if c.is_whitespace() || (c == '(' && matches!(&src[word..i], "" | "OR" | "AND" | "NOT")) {
                word = i + c.len_utf8();
            }
        }
        out.push(c);
    }
    out
}
