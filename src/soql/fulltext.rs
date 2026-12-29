//! RECHERCHE LIBRE PAR L'INDEX PLEIN TEXTE (FTS5), À RÉSULTAT IDENTIQUE.
//!
//! Un terme libre se compile en `message LIKE '%terme%'` : une SOUS-CHAÎNE, trouvée en lisant chaque ligne.
//! Un index FTS5 cherche des JETONS : l'interroger à la place rendrait d'autres lignes (`erreur` ne trouverait
//! plus `CodeErreur42`). L'index sert donc de PRÉ-FILTRE, jamais de réponse : il désigne un ENSEMBLE QUI
//! CONTIENT toutes les lignes voulues, et le `LIKE` d'origine tranche sur elles. Quand le terme ne permet pas de
//! prouver cette inclusion, l'index n'est pas consulté et le SQL reste celui d'avant.
//!
//! LA PREUVE, PAR GENRE D'INDEX (seuls les caractères ASCII du terme sont utilisés, le reste est ignoré) :
//!  - `Trigram` : toute suite de 3 caractères ou plus du terme est une suite de la ligne, donc de ses trigrammes ;
//!  - `Words` : un mot du terme est un JETON ENTIER de la ligne s'il est précédé, DANS LE TERME, d'un
//!    séparateur. Le premier mot du terme peut être la fin d'un mot plus long : il n'est jamais utilisé. Le
//!    dernier peut en être le début : il est cherché comme PRÉFIXE. Un terme d'un seul mot (`erreur`) ne donne
//!    donc rien à cet index-là ; `10.0.0.5`, `/etc/passwd` ou `"login failed"` si.
//!
//! CE N'EST PAS TOUJOURS PLUS RAPIDE, ET C'EST AU CONSOMMATEUR DE CHOISIR, requête par requête : l'index rend
//! TOUTES les lignes du terme avant les bornes de temps et avant `head`. Mesuré sur un million de lignes
//! (SQLite 3.55) : une adresse rare passe de 158 à 3 ms ; un terme présent dans une ligne sur deux, cherché
//! dans 1 % de la période, passe de 1 à 235 ms, et de moins de 1 à 787 ms devant `sort -ts | head 100`. Le
//! consommateur connaît la fenêtre et peut compter les lignes du terme avec une limite ; pas le compilateur.
//!
//! `%` et `_` du terme sont des jokers du `LIKE` d'origine : ils coupent le terme, comme un caractère non ASCII.
//! Le repli de casse de FTS5 couvre celui de `LIKE` (ASCII), et le retrait des accents n'enlève pas de ligne.

use super::soql_qid;

/// Comment l'index découpe le texte (l'option `tokenize` de la table FTS5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullTextTokens {
    /// `tokenize='trigram'`, `case_sensitive 0` (le défaut).
    Trigram,
    /// `unicode61` (le défaut de FTS5, avec ou sans `remove_diacritics`). `token_chars` : les caractères ASCII
    /// de son option `tokenchars`, `""` si elle est absente. L'option `separators` n'est pas prise en charge.
    Words { token_chars: &'static str },
}

/// L'index plein texte de la colonne de terme libre d'une base.
///
/// CE QUE LE CONSOMMATEUR GARANTIT — le compilateur ne peut pas le vérifier, et une ligne absente de l'index
/// serait une ligne absente du résultat : l'index est À JOUR pour toutes les lignes de la table (déclencheurs
/// d'insertion, de suppression et de mise à jour, ou index reconstruit), `rowid` y vaut la clé `row_key`, et la
/// table est créée avec `detail=full` (le défaut de FTS5 : sans lui, une suite de mots ne se cherche pas).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullTextIndex {
    /// Table virtuelle FTS5 (`event_fts`).
    pub table: String,
    /// Colonne de cette table qui porte le texte de la colonne de terme libre (`message`).
    pub column: String,
    /// Colonne de la table de BASE égale au `rowid` de l'index (`id`).
    pub row_key: String,
    pub tokens: FullTextTokens,
}

impl FullTextIndex {
    /// Condition SQLite qui retient AU MOINS toutes les lignes dont la colonne contient `term` (le texte du
    /// terme, tel que `LIKE` le lit), ou `None` si l'index ne permet pas de le garantir.
    pub(crate) fn sqlite_prefilter(&self, term: &str) -> Option<String> {
        let phrases = match self.tokens {
            FullTextTokens::Trigram => trigram_phrases(term),
            FullTextTokens::Words { token_chars } => word_phrases(term, token_chars),
        };
        if phrases.is_empty() {
            return None;
        }
        // Colonne et phrases entre guillemets FTS5 (`"` doublé), puis le tout en littéral SQL (`'` doublé).
        let query = format!("{} : ({})", soql_qid(&self.column), phrases.join(" AND "));
        let table = soql_qid(&self.table);
        Some(format!(
            "{} IN (SELECT rowid FROM {table} WHERE {table} MATCH '{}')",
            soql_qid(&self.row_key),
            query.replace('\'', "''")
        ))
    }
}

/// Un caractère du terme dont on ne sait pas ce que la ligne porte à sa place, ou ce que l'index en fait.
fn opaque(c: char) -> bool {
    !(c == ' ' || c.is_ascii_graphic()) || c == '%' || c == '_'
}

fn trigram_phrases(term: &str) -> Vec<String> {
    term.split(opaque).filter(|run| run.len() >= 3).map(soql_qid).collect()
}

/// Chaque suite de mots sûrs du terme devient une phrase FTS5 ; le mot qui touche la fin du terme, ou un
/// caractère opaque, est un préfixe (`"b c" *`).
fn word_phrases(term: &str, token_chars: &str) -> Vec<String> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || (token_chars.contains(c) && !opaque(c));
    let mut phrases = Vec::new();
    for run in term.split(opaque) {
        // Les mots précédés d'un séparateur, et si un séparateur les suit aussi.
        let mut words: Vec<(&str, bool)> = Vec::new();
        let mut start: Option<usize> = None;
        for (i, c) in run.char_indices() {
            match (is_word(c), start) {
                (true, None) => start = Some(i),
                (false, Some(b)) => {
                    if b > 0 {
                        words.push((&run[b..i], true));
                    }
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(b) = start.filter(|b| *b > 0) {
            words.push((&run[b..], false));
        }
        if let Some((_, closed)) = words.last() {
            let text: Vec<&str> = words.iter().map(|(w, _)| *w).collect();
            phrases.push(format!("{}{}", soql_qid(&text.join(" ")), if *closed { "" } else { " *" }));
        }
    }
    phrases
}
