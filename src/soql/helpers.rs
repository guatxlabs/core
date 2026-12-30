//! Helpers d'émission SOQL (schéma-indépendants — portés verbatim de Plume).
//!
//! Extrait mécaniquement de `soql.rs` (découpage en sous-modules) : PUR DÉPLACEMENT, aucune
//! ligne de logique/SQL modifiée — seules des visibilités privées ont été relevées à `pub(crate)`
//! pour rester joignables depuis le module parent. Comportement byte-identique (cf. `tests/plume_parity.rs`).

use super::*;

// ---------------------------------------------------------------------------------------------
// Helpers (schéma-indépendants — portés verbatim de Plume).
// ---------------------------------------------------------------------------------------------

/// Découpe un texte en jetons (espaces = séparateurs, sauf entre guillemets `"`). PUBLIC : la
/// route-rollup de Plume (`try_rollup_route`, qui reste côté daemon à la bascule) en dépend.
/// Sortie STRICTEMENT identique à l'historique : `soql_tokenize_marked` en est la source unique,
/// on n'en retire que le marqueur de guillemets.
pub fn soql_tokenize(s: &str) -> Vec<String> {
    soql_tokenize_marked(s)
        .into_iter()
        .map(|t| t.text)
        .collect()
}

/// Un jeton, avec DE QUOI DÉCIDER SI SA PARTIE GAUCHE EST DU TEXTE QUE L'UTILISATEUR A QUOTÉ.
///
/// POURQUOI CETTE STRUCTURE : `soql_tokenize` JETTE les guillemets, donc l'aval ne peut plus
/// distinguer `search "user-agent=curl"` (une PHRASE que l'analyste cherche telle quelle) de
/// `search user-agent=curl` (un nom de champ mal écrit). Un simple booléen « ce jeton contenait un
/// guillemet » NE SUFFIT PAS, et c'est la cause racine MESURÉE du contournement : dans
/// `x-forwarded-for="10.0.0.1"` les guillemets n'entourent que la VALEUR, la partie gauche reste un
/// nom de champ nu — un booléen de jeton exemptait pourtant le jeton ENTIER. On conserve donc la
/// position réelle de la quotation, pas sa simple présence.
#[derive(Clone)]
pub(crate) struct SoqlTok {
    /// Texte du jeton, guillemets RETIRÉS (strictement ce que rendait l'historique `soql_tokenize`).
    pub(crate) text: String,
    /// Bornes OCTETS du jeton dans le texte qui a été tokenisé, GUILLEMETS COMPRIS : `&src[beg..end]`
    /// rend exactement les octets que l'utilisateur a tapés pour ce jeton (cf. `soql_bad_field_msg`,
    /// qui suggère ce texte-là et non une reconstruction).
    pub(crate) beg: usize,
    pub(crate) end: usize,
    /// Nombre d'OCTETS DE TÊTE de `text` qui ont été produits À L'INTÉRIEUR de guillemets.
    lead: usize,
    /// Un guillemet est resté OUVERT à la fin du texte : la quotation n'est pas close.
    open: bool,
}

impl SoqlTok {
    /// LA décision, prise ICI ET NULLE PART AILLEURS : « les `n` premiers octets de ce jeton
    /// sont-ils du texte que l'utilisateur a lui-même mis entre guillemets ? »
    ///
    /// C'est le SEUL prédicat d'exemption de la garde de nom de champ, et il porte sur un PRÉFIXE
    /// (la partie gauche d'un opérateur), jamais sur le jeton entier :
    /// dans `"user-agent=curl"` tout le jeton vient des guillemets, donc sa partie gauche aussi : c'est
    /// une PHRASE ; dans `x-forwarded-for="1"` seule la VALEUR en vient, la partie gauche reste nue :
    /// c'est un FILTRE, et la garde s'applique.
    ///
    /// Une quotation NON CLOSE n'exempte rien (`open`) : sinon un seul `"` égaré suffirait à faire
    /// passer n'importe quel jeton pour une phrase.
    pub(crate) fn quoted_prefix(&self, n: usize) -> bool {
        !self.open && self.lead >= n
    }

    /// Recolle `other` à la fin de ce jeton (cf. `soql_glue_spaced_ops`) : le TEXTE se concatène, les
    /// bornes source s'étendent jusqu'à celles d'`other` (le fragment fusionné couvre donc les octets
    /// SOURCE des deux, séparateurs compris), la quotation de tête reste celle du PREMIER fragment, et
    /// une quotation non close de l'un contamine le tout.
    pub(crate) fn absorb(&mut self, other: &SoqlTok) {
        self.text.push_str(&other.text);
        self.end = other.end;
        self.open |= other.open;
    }

    /// Les octets SOURCE dont ce jeton provient, guillemets RETIRÉS. C'est ce texte-là qui est
    /// suggéré à l'utilisateur (cf. `soql_bad_field_msg`) plutôt qu'une reconstruction depuis le
    /// jeton, laquelle perdait les espaces et la ponctuation qu'il avait tapés.
    ///
    /// Les guillemets sont RETIRÉS parce que ce sont des DÉLIMITEURS que le tokenizer ne conserve
    /// jamais : un terme qui en contient ne peut pas être re-quoté tel quel (SOQL n'a pas
    /// d'échappement). Que re-jouer la suggestion rende bien un plein-texte SUR CE TEXTE est MESURÉ
    /// (`s11_error_suggestion_is_the_users_own_text`), pas déduit.
    ///
    /// PORTÉE EXACTE, MESURÉE ET NON UNIVERSELLE (contre-exemples relevés sur 400 suggestions tirées
    /// d'un corpus adverse, IDENTIQUES sur le tag public v0.2.0 — limite pré-existante, pas une
    /// conséquence de la garde) : 389 rendent bien `message LIKE '%<ce texte>%'` ; les 11 autres
    /// rendent une ÉGALITÉ/COMPARAISON, parce que le texte suggéré commence lui-même par un
    /// identifiant VALIDE suivi d'un opérateur (`b: not in ()` -> `$.b = ' not in ()'`,
    /// `source=web … In ()` -> `"source" = 'web … In ()'`). Le texte reste celui de l'utilisateur ;
    /// c'est sa RELECTURE qui diffère, et elle suit le chemin quoté historique à l'octet près.
    pub(crate) fn source_unquoted(&self, src: &str) -> String {
        src[self.beg..self.end].replace('"', "")
    }
}

/// Comme `soql_tokenize`, mais rend des `SoqlTok` (position de la quotation + bornes source) au lieu
/// de simples `String`. La CONSTRUCTION DU TEXTE du jeton est inchangée ligne pour ligne : mêmes
/// jetons, même découpe, même retrait des guillemets — `soql_tokenize` n'en est plus qu'une projection.
pub(crate) fn soql_tokenize_marked(s: &str) -> Vec<SoqlTok> {
    let mut out: Vec<SoqlTok> = Vec::new();
    let mut cur = String::new();
    let (mut inq, mut lead, mut in_lead, mut beg, mut started) =
        (false, 0usize, true, 0usize, false);
    for (i, c) in s.char_indices() {
        match c {
            '"' => {
                if !started {
                    beg = i;
                    started = true;
                }
                inq = !inq;
            }
            c if c.is_whitespace() && !inq => {
                if !cur.is_empty() {
                    out.push(SoqlTok {
                        text: std::mem::take(&mut cur),
                        beg,
                        end: i,
                        lead,
                        open: false,
                    });
                }
                started = false;
                lead = 0;
                in_lead = true;
            }
            c => {
                if !started {
                    beg = i;
                    started = true;
                }
                // Le préfixe quoté s'arrête au PREMIER caractère produit hors guillemets.
                if in_lead {
                    if inq {
                        lead += c.len_utf8();
                    } else {
                        in_lead = false;
                    }
                }
                cur.push(c);
            }
        }
    }
    if !cur.is_empty() {
        out.push(SoqlTok {
            text: cur,
            beg,
            end: s.len(),
            lead,
            open: inq,
        });
    }
    out
}

pub(crate) fn soql_ident_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// UN NOM DE CHAMP LISIBLE par la compilation en cours : un identifiant (`soql_ident_ok`), ou, si le schéma le
/// demande (`with_hyphenated_fields`), un nom à tirets (`user-agent`) : une lettre ou `_` en tête, pas de tiret
/// en fin. Un tel nom n'est émis QU'EN identifiant quoté (`soql_qid`) ou en clé JSON, où un tiret ne
/// signifie rien ; il ne contient ni guillemet, ni point, ni crochet.
///
/// NE VAUT QUE POUR UN CHAMP. Un nom de table de `lookup`, de métrique, de macro, d'objet de savoir, une
/// cible d'`eval` ou un groupe de `rex` restent des identifiants (`soql_ident_ok`).
pub(crate) fn soql_field_ok(s: &str) -> bool {
    soql_ident_ok(s) || (reading().hyphen && !s.contains('.') && !s.ends_with('-') && soql_fieldish(s))
}

/// TRUE si `s` a la FORME d'un nom de champ, c'est-à-dire si un jeton `s<op>valeur` PRÉTEND filtrer un
/// champ : commence par une lettre ASCII ou `_`, et ne contient que `[A-Za-z0-9_.-]`. Sert à distinguer
/// un nom de champ MAL ÉCRIT (`x-forwarded-for`, `http.status` -> erreur explicite) d'un terme dont la
/// partie gauche ne prétend pas nommer un champ (horodatage `10:00:00`, chemin/URL), qui garde le scan
/// plein-texte. Un identifiant VALIDE (`soql_ident_ok`) est un sous-ensemble de cette forme.
/// DEUX APPELANTS, tous deux dans `mod.rs` : le recollage `soql_glue_spaced_ops` (pour que la forme
/// espacée `foo-bar = 1` redevienne UN jeton) et la garde de `table_conds`. Cette fonction NE SAIT
/// RIEN des guillemets : l'exemption d'un texte quoté est tranchée par `SoqlTok::quoted_prefix`.
pub(crate) fn soql_fieldish(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

// ---------------------------------------------------------------------------------------------
// CLAUSE `champ [not] in (…)` — LE SEUL ENDROIT OÙ SON NOM DE CHAMP EST OBTENU.
//
// POURQUOI UN TYPE, ET PAS UNE REGEX PARTAGÉE. Deux étapes reconnaissent cette clause (le pré-pass
// du filtre de base, l'étape `where`). Tant que chacune lisait le groupe 1 d'une regex commune, la
// question « quel champ cette clause réclame-t-elle ? » se posait EN DEHORS de la définition de la
// clause, et un troisième appelant l'aurait posée à sa façon. Ici la regex et ses groupes sont
// PRIVÉS au module : un appelant reçoit un `InClause` dont TOUS les champs sont privés, et le seul
// accès au nom est `InClause::field()`, qui décide. Poser la question autrement ne compile pas.
// ---------------------------------------------------------------------------------------------

/// Grammaire de la clause. Groupe 1 = le JETON qui précède `in` — `[^\s]+`, c'est-à-dire jusqu'au
/// BLANC : la frontière de jeton que `soql_tokenize_marked` applique, et la seule de ce langage.
/// AUCUN caractère n'est déclaré « autorisé au milieu d'un nom » ni exclu du jeton. Groupe 2 =
/// `not ` optionnel ; groupe 3 = le mot-clé `in` (sa POSITION sert au test de quotation) ; groupe 4
/// = le DÉLIMITEUR OUVRANT de la liste ; groupe 5 = l'intérieur de la liste. `[^()]*` interdit
/// l'imbrication (motif fini, pas de ReDoS).
/// LES DEUX DÉLIMITEURS DE LA LISTE D'UNE CLAUSE `in`, NOMMÉS UNE SEULE FOIS. La regex ci-dessous
/// est CONSTRUITE à partir d'eux, et le gate de perf du pré-pass (`in_prepass_possible`) les LIT
/// d'ici : la grammaire n'est décrite qu'à cet endroit, donc en changer le délimiteur change la
/// reconnaissance ET le gate ENSEMBLE. Avant, `(` était nommé une SECONDE fois dans `table_conds`
/// (`first.contains('(')`) : les deux pouvaient diverger — sans danger (le gate qui n'ouvre pas
/// SAUTE le pré-pass, la clause repart en plein-texte, aucun filtre n'est émis), mais la phrase
/// « la grammaire est décrite à un seul endroit » était fausse. Elle est vraie maintenant.
const IN_LIST_OPEN: char = '(';
const IN_LIST_CLOSE: char = ')';

fn in_clause_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        let o = regex::escape(&IN_LIST_OPEN.to_string());
        let c = regex::escape(&IN_LIST_CLOSE.to_string());
        // IDENTIQUE À L'OCTET à l'ancienne littérale quand (o,c) == ('(' ,')') :
        // `(?i)([^\s]+)\s+(not\s+)?(in)\s*(\()([^()]*)\)` — vérifié par test.
        regex::Regex::new(&format!(r"(?i)([^\s]+)\s+(not\s+)?(in)\s*({o})([^{o}{c}]*){c}")).unwrap()
    })
}

/// LE PRÉ-PASS `in` PEUT-IL TROUVER QUELQUE CHOSE ICI ? PERF SEULEMENT : évite de lancer la regex
/// sur un filtre qui ne peut contenir aucune liste. DÉRIVÉ du délimiteur ci-dessus, donc il suit la
/// grammaire au lieu de la répéter. Propriété qui le rend sûr, et qui est TESTÉE : un texte que la
/// regex reconnaîtrait ouvre forcément ce gate (il contient le délimiteur ouvrant).
pub(crate) fn in_prepass_possible(s: &str) -> bool {
    s.contains(IN_LIST_OPEN)
}

/// TRUE si l'octet `pos` de `s` tombe À L'INTÉRIEUR d'un littéral entre guillemets (nombre de `"`
/// AVANT `pos` impair). Même sémantique de guillemet que `soql_tokenize_marked` (`"` bascule l'état,
/// pas d'échappement). `"` étant ASCII, compter les octets `"` == compter les caractères `"` (jamais
/// un octet de continuation UTF-8) ; `pos` provient d'un match regex, donc c'est une frontière de
/// caractère valide -> `s[..pos]` est sûr.
fn quote_level_odd(s: &str, pos: usize) -> bool {
    s[..pos].bytes().filter(|&b| b == b'"').count() % 2 == 1
}

/// UNE clause `champ [not] in (…)` reconnue dans un texte de filtre. Champs PRIVÉS (cf. bandeau).
pub(crate) struct InClause<'a> {
    /// Le texte complet de la clause, tel qu'il a été tapé (préfixe de groupement compris).
    text: &'a str,
    /// Le JETON qui précède `in`, tel qu'il a été tapé.
    token: &'a str,
    /// Le préfixe de GROUPEMENT retiré de la tête du jeton (cf. `field`).
    grouping: &'a str,
    /// Le nom RÉCLAMÉ : le jeton MOINS son préfixe de groupement. Validé par `field()`, jamais lu ailleurs.
    claimed: &'a str,
    /// Les deux bouts de la clause dont le NIVEAU DE QUOTATION décide qu'elle est réelle (cf. `quoted_end`).
    token_start: usize,
    kw_start: usize,
    negate: bool,
    /// L'intérieur de la liste, brut.
    list: &'a str,
}

impl<'a> InClause<'a> {
    /// Construit la clause à partir d'un match. LE NOM EST DÉRIVÉ ICI, EN DEUX TEMPS :
    ///  1. LA FRONTIÈRE — le jeton va jusqu'au blanc (groupe 1), donc le nom réclamé est TOUT le
    ///     jeton. Rien n'est énuméré comme « autorisé au milieu d'un nom ».
    ///  2. LE GROUPEMENT — une répétition du délimiteur OUVRANT DE LA LISTE DE CETTE CLAUSE
    ///     (groupe 4, LU dans le match, pas écrit ici) en TÊTE du jeton n'appartient à aucun nom :
    ///     c'est du groupement. Elle est retirée EN TÊTE seulement, jamais au milieu, et réémise
    ///     verbatim par l'appelant (`grouping()`), donc rien du texte de l'utilisateur ne disparaît.
    ///
    /// Le reste doit être un nom de champ ENTIER (`soql_field_ok`, cf. `field`).
    fn from_caps(caps: &regex::Captures<'a>) -> InClause<'a> {
        let token = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let open = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let mut cut = 0usize;
        while !open.is_empty() && token[cut..].starts_with(open) {
            cut += open.len();
        }
        InClause {
            text: caps.get(0).map(|m| m.as_str()).unwrap_or(""),
            token,
            grouping: &token[..cut],
            claimed: &token[cut..],
            token_start: caps.get(1).map(|m| m.start()).unwrap_or(0),
            kw_start: caps.get(3).map(|m| m.start()).unwrap_or(0),
            negate: caps.get(2).is_some(),
            list: caps.get(5).map(|m| m.as_str()).unwrap_or(""),
        }
    }

    /// LE NOM DE CHAMP QUE CETTE CLAUSE RÉCLAME, ou le texte à REFUSER EN LE NOMMANT EN ENTIER.
    ///
    /// C'est le seul accès au nom : les champs sont privés, donc aucun appelant — présent ou futur —
    /// ne peut prendre un fragment du jeton pour un nom de champ. Conséquence dérivée : tout
    /// caractère situé ailleurs qu'en tête de groupement rend le jeton non identifiant et REFUSE la
    /// clause, y compris un caractère que ce code ne nomme nulle part. La seule erreur possible par
    /// omission est donc un REFUS, jamais un filtre sur un champ que l'utilisateur n'a pas nommé.
    pub(crate) fn field(&self) -> Result<&'a str, &'a str> {
        if soql_field_ok(self.claimed) {
            Ok(self.claimed)
        } else if self.claimed.is_empty() {
            Err(self.token) // rien après le groupement : on nomme ce qui a été tapé
        } else {
            Err(self.claimed)
        }
    }

    /// Le préfixe de GROUPEMENT du jeton. L'appelant le RÉÉMET dans le texte résiduel : il n'est pas
    /// consommé par la clause, il appartient au reste du filtre.
    pub(crate) fn grouping(&self) -> &'a str {
        self.grouping
    }

    /// Le texte de la clause, tel qu'il a été tapé (échappatoire suggérée à l'utilisateur).
    pub(crate) fn text(&self) -> &'a str {
        self.text
    }

    pub(crate) fn negate(&self) -> bool {
        self.negate
    }

    /// LES VALEURS DE LA LISTE. LA PORTE VOISINE DE `FieldList`, ET SA FRONTIÈRE, ÉCRITE ICI —
    /// c'est une LISTE DE VALEURS, pas une liste de NOMS DE CHAMPS, et les deux ne peuvent pas
    /// décider pareil parce que leurs DOMAINES diffèrent : la chaîne vide n'est PAS un nom de champ
    /// (`soql_ident_ok("")` est faux -> `FieldList` refuse), mais c'est une VALEUR légitime (un
    /// événement peut porter `host=''`).
    ///
    /// CE QUI EST TESTÉ EST DONC LE TEXTE ÉCRIT, PAS LA VALEUR OBTENUE — l'ordre des deux opérations
    /// est la décision :
    ///  - une entrée dont le TEXTE est vide n'est PAS une valeur : c'est une SUITE DE SÉPARATEURS,
    ///    indiscernable d'un seul (`in (a,,b)` == `in (a,b)`), exactement comme `table a,,b` rend
    ///    `a` et `b`. LIMITE ASSUMÉE ET MESURÉE, de même forme que celle de `commas_or_blanks`.
    ///  - une entrée ÉCRITE `""` est la chaîne vide DEMANDÉE et elle SURVIT (`in ("",b)` rend
    ///    `IN ('','b')`) : elle est filtrée AVANT le retrait des guillemets, sinon elle devenait
    ///    indiscernable d'un séparateur et disparaissait sans un mot (mesuré avant : `IN ('b')`).
    ///
    /// La LISTE ENTIÈREMENT vide (`in ()`, `in (,,)`) rend zéro valeur : CORE-4 la replie sur
    /// `1=0`/`1=1` chez l'appelant, SQLite n'ayant pas de `IN ()`. Les trims autour de la valeur sont
    /// conservés VERBATIM (parité Plume).
    pub(crate) fn values(&self) -> Vec<String> {
        self.list
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.trim_matches('"').trim().to_string())
            .collect()
    }

    /// CORE-1 : une clause n'est RÉELLE que si SES DEUX BOUTS — le début du jeton ET le mot-clé `in` —
    /// sont au niveau de quotation 0 dans `src`. Les deux tests sont nécessaires, chacun couvre un cas
    /// mesuré que l'autre laisse passer :
    ///  - `message="user in (a,b)"` : le jeton commence hors quotes (`message="user`) mais le mot-clé
    ///    est DANS le littéral -> pas une clause : le tokenizer en fait l'égalité `message = '…'`.
    ///  - `"abc def" in (1,2)` : le mot-clé est hors quotes mais le jeton (`def"`) commence DEDANS ->
    ///    pas une clause non plus : c'est une PHRASE quotée suivie de texte libre.
    pub(crate) fn quoted_end(&self, src: &str) -> bool {
        quote_level_odd(src, self.token_start) || quote_level_odd(src, self.kw_start)
    }
}

/// Reconnaît chaque clause `in` de `src` et remplace son texte par ce que rend `f`. La regex et ses
/// groupes ne sortent JAMAIS d'ici : `f` ne reçoit qu'un `InClause`.
pub(crate) fn in_clauses_replace(src: &str, mut f: impl FnMut(InClause<'_>) -> String) -> String {
    in_clause_re()
        .replace_all(src, |caps: &regex::Captures| f(InClause::from_caps(caps)))
        .into_owned()
}

/// La clause qui couvre `expr` EN ENTIER, groupement compris — pour l'étape `where`, qui n'a pas de
/// grammaire de groupement (mesuré : `where (count > 5)` est refusé, et l'était déjà). Un préfixe de
/// groupement signifie donc qu'il reste de la structure que `where` ne sait pas lire : ce n'est pas
/// une clause pure, et l'expression repart sur le chemin `champ op valeur`. Une liste VIDE non plus
/// (`in ()`) : le `where` scalaire la traite comme avant.
pub(crate) fn in_clause_whole(expr: &str) -> Option<(String, bool, Vec<String>)> {
    let caps = in_clause_re().captures(expr)?;
    let m = caps.get(0)?;
    if m.start() != 0 || m.end() != expr.len() {
        return None;
    }
    let c = InClause::from_caps(&caps);
    if !c.grouping().is_empty() {
        return None;
    }
    let vals = c.values();
    if vals.is_empty() {
        return None;
    }
    // `where` valide lui-même le nom (libellé propre, sans suggestion) : on lui rend le nom RÉCLAMÉ,
    // valide ou non, et jamais un fragment de jeton.
    let field = match c.field() {
        Ok(f) => f,
        Err(bad) => bad,
    };
    Some((field.to_string(), c.negate(), vals))
}

// ---------------------------------------------------------------------------------------------
// LISTE DE NOMS DE CHAMPS SÉPARÉE PAR DES VIRGULES — UN SEUL ENDROIT DÉCIDE DE SA VALIDITÉ.
//
// LE DÉFAUT QUE CE TYPE FERME, ET SA PORTÉE. `.filter(|s| !s.is_empty())` posé sur une telle liste
// FAIT DISPARAÎTRE en silence une entrée que l'utilisateur a écrite — et, quand il n'en reste
// aucune, laisse l'étape émettre du SQL SYNTAXIQUEMENT INVALIDE ou s'évaporer sans un mot. Le
// correctif précédent l'avait retiré d'UNE étape (`metric ... by`) ; il vivait encore, ligne pour
// ligne, dans `by_fields` (donc `stats by`, `timechart by`, `eventstats by`) ET dans `compile_fields`
// et `compile_dedup`. Mesuré : `stats count by` -> `SELECT ,COUNT(*) … GROUP BY ` ; `fields` ->
// `SELECT  FROM (…)` ; `timechart … by ,` -> le `by` demandé disparaît ; `fields ,src_ip` /
// `dedup ,src_ip` -> entrée vide jetée sans un mot.
//
// LE CHAMP EST PRIVÉ : la seule façon d'obtenir une `FieldList` est de passer par un de ses deux
// constructeurs. Une étape qui découperait la chaîne elle-même n'obtiendrait pas de `FieldList`, et
// les émetteurs (`by_fields`, `compile_fields`, `compile_dedup`, `compile_table`, `metric_base`) en
// prennent une. La règle n'est donc pas « pensez à valider », c'est le type.
//
// DEUX CONSTRUCTEURS, PARCE QU'IL Y A DEUX GRAMMAIRES — pas deux politiques :
//   - `commas` : le séparateur est la VIRGULE SEULE (`by`, `fields`, `dedup` ; `fields a b` est
//     refusé, mesuré). Une entrée vide y est donc forcément une virgule de trop TAPÉE par
//     l'utilisateur -> refus.
//   - `commas_or_blanks` : le jeu de séparateurs contient le BLANC (`table a b` est légitime,
//     mesuré). Une SUITE de séparateurs y est indiscernable d'un seul (`table a, b`, `table a,b`,
//     `table a  b`), donc les suites sont réduites — LIMITE ASSUMÉE ET MESURÉE : `table a,,b` rend
//     bien `a` et `b`. Ce qui reste fermé des deux côtés : une liste VIDE est refusée, jamais un
//     `table` qui ne projette rien en silence.
// ---------------------------------------------------------------------------------------------

/// L'entrée qui a fait refuser une liste. `Display` rend `(vide)` pour une entrée vide et
/// `(liste vide)` pour une liste sans aucune entrée : un message qui nomme le vide par une chaîne
/// vide ne dit rien à l'utilisateur.
pub(crate) struct BadFieldEntry(Option<String>);

impl std::fmt::Display for BadFieldEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            None => f.write_str("(liste vide)"),
            Some(s) if s.is_empty() => f.write_str("(vide)"),
            Some(s) => f.write_str(s),
        }
    }
}

/// Une liste de noms de champs, VALIDÉE. Champ privé (cf. bandeau).
pub(crate) struct FieldList(Vec<String>);

impl FieldList {
    /// Liste séparée par des VIRGULES SEULES (`by`, `fields`, `dedup`). AUCUNE ENTRÉE N'EST JETÉE :
    /// la liste part telle quelle à `soql_field_ok`, qui tranche — et lui seul. Une étape sans
    /// argument donne `"".split(',')` = UNE entrée vide, refusée comme les autres : aucun cas
    /// particulier à écrire, et aucune liste demandée ne peut s'évaporer.
    pub(crate) fn commas(raw: &str) -> Result<FieldList, BadFieldEntry> {
        Self::check(raw.split(',').map(|s| s.trim().to_string()).collect())
    }

    /// Liste dont le jeu de séparateurs contient le BLANC (`table`). Les SUITES de séparateurs sont
    /// réduites (elles sont indiscernables d'un seul, cf. bandeau) ; une liste VIDE reste refusée.
    pub(crate) fn commas_or_blanks(raw: &str) -> Result<FieldList, BadFieldEntry> {
        Self::check(
            raw.split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
        )
    }

    /// LE site de décision, partagé par les deux grammaires : liste vide -> refus ; sinon la première
    /// entrée qui n'est pas un identifiant -> refus, en la nommant.
    fn check(entries: Vec<String>) -> Result<FieldList, BadFieldEntry> {
        if entries.is_empty() {
            return Err(BadFieldEntry(None));
        }
        match entries.iter().find(|e| !soql_field_ok(e)) {
            Some(bad) => Err(BadFieldEntry(Some(bad.clone()))),
            None => Ok(FieldList(entries)),
        }
    }

    pub(crate) fn into_vec(self) -> Vec<String> {
        self.0
    }
}

/// Échappe une valeur pour un littéral chaîne SQL (doublage des `'`). PUBLIC (cf. `soql_tokenize`).
pub fn soql_esc(s: &str) -> String {
    s.replace('\'', "''")
}

/// Quoting d'identifiant style SQLite : double-quote + doublage des `"` internes. PORTÉ DE PLUME
/// (DIVERGENCE 2). Indispensable pour les alias/identifiants GÉNÉRÉS (`AS X`, `GROUP BY X`,
/// `ORDER BY X`, `USING(X)`) : `soql_ident_ok` autorise des MOTS RÉSERVÉS SQLite (`order`, `group`,
/// `where`, `from`, `select`...) qui, en position d'identifiant NU, déclenchent `near "X": syntax
/// error`. Les noms passent déjà `soql_ident_ok` (pas de `"` réel) ; le doublage reste correct par
/// sécurité. PUBLIC : la route-rollup de Plume en dépend à la bascule.
pub fn soql_qid(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub(crate) fn soql_num(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let mut parts = s.split('.');
    let int = parts.next().unwrap_or("");
    let frac = parts.next();
    parts.next().is_none()
        && !int.is_empty() && int.bytes().all(|b| b.is_ascii_digit())
        && frac.map_or(true, |f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
}

/// count | count(f) | sum(f) | avg(f) | min(f) | max(f) | dc(f)  -> (expr SQL, alias).
/// DIVERGENCE 1 (parité Plume) : la réf de champ agrégée passe par `soql_field` -> un champ JSON
/// devient `COUNT(json_extract(fields,'$.X'))` / `COUNT(DISTINCT json_extract(...))` et NON `COUNT(X)`
/// nu (colonne inexistante -> erreur SQL -> `eval_value=0` -> RÈGLE MUETTE). Rend `stats dc(vhost)
/// by src_ip` fonctionnel (recon multi-vhost, T1595). Une colonne réelle / un alias de stage est
/// quoté via `soql_field` (gère les mots réservés).
pub(crate) fn soql_agg(tok: &str, cols: &[String], json_field: Option<&str>, d: &dyn Dialect) -> Result<(String, String), String> {
    if tok == "count" {
        return Ok(("COUNT(*)".to_string(), "count".to_string()));
    }
    if let Some(o) = tok.find('(') {
        if tok.ends_with(')') {
            let func = &tok[..o];
            let field = &tok[o + 1..tok.len() - 1];
            if !soql_field_ok(field) {
                return Err(format!("champ invalide : {field}"));
            }
            let qf = soql_field(field, cols, json_field, d);
            let sql = match func {
                "count" => format!("COUNT({qf})"),
                "sum" => format!("SUM({qf})"),
                "avg" => format!("AVG({qf})"),
                "min" => format!("MIN({qf})"),
                "max" => format!("MAX({qf})"),
                "dc" => format!("COUNT(DISTINCT {qf})"),
                // OP 1 : agrégats LISTE (recon multi-valeur). `values` = valeurs DISTINCTES groupées,
                // `list` = toutes (avec doublons). Anti-explosion mémoire (budget 2 Go) : la string
                // concaténée est BORNÉE à 4096 c. par `substr(...,1,4096)` (un GROUP_CONCAT non borné
                // sur un champ à forte cardinalité gonflerait la ligne agrégée sans limite).
                "values" => d.group_concat_bounded(&qf, true, 4096),
                "list" => d.group_concat_bounded(&qf, false, 4096),
                _ => return Err(format!("fonction stats inconnue : {func}")),
            };
            return Ok((sql, func.to_string()));
        }
    }
    Err(format!("stats : syntaxe invalide '{tok}' (count | sum(f) | avg(f) | min(f) | max(f) | dc(f) | values(f) | list(f))"))
}

// ---------------------------------------------------------------------------------------------
// BORNES D'EXPLOITATION DE LA COMPILATION — le texte de requête est une ENTRÉE NON FIABLE
// (CONTRIBUTING.md), et la compilation a lieu AVANT tout budget d'exécution du store : elle doit
// donc porter ses propres bornes. Chacune a un DÉFAUT SÛR et se règle par l'environnement (choix
// d'exploitation). Au DÉPASSEMENT : une ERREUR CLAIRE est rendue à l'appelant — jamais un panic,
// jamais une valeur substituée en silence.
//
//   GUATX_SOQL_MAX_SPAN_SECS  défaut 315360000 (10 ans)  bucket `timechart span=` (secondes)
//   GUATX_SOQL_MAX_STAGES     défaut 64                  nombre d'étapes de pipe d'un pipeline
//   GUATX_SOQL_MAX_SQL_BYTES  défaut 1048576 (1 Mio)      taille du SQL émis, vérifiée APRÈS chaque étape
//   GUATX_SOQL_MAX_TEXT_BYTES défaut 1048576 (1 Mio)      taille du TEXTE de requête accepté
//
// PORTÉE EXACTE de la borne de SQL : elle est vérifiée APRÈS chaque étape (base, champs calculés,
// lookups automatiques, puis chaque étape de pipe). Le pic TRANSITOIRE d'UNE étape n'est donc pas
// borné par elle : c'est la borne du TEXTE d'entrée qui le contient. Mesure du couple : 400 006
// octets de texte -> 4 600 089 octets de SQL (amplification ×11,5) AVANT refus.
//
// Une variable PRÉSENTE mais illisible (non numérique, ≤ 0, au-dessus du PLAFOND) est une ERREUR de
// configuration rendue à l'appelant, PAS un retour muet au défaut : une borne que l'opérateur croit
// avoir posée ne doit jamais être ignorée en silence. Conséquence assumée : tant que la variable est
// illisible, TOUTE requête qui consulte cette borne échoue (fail-closed), et le message le dit —
// c'est une erreur de CONFIGURATION SERVEUR, pas une erreur de la requête de l'utilisateur.
//
// PLAFOND DE SÛRETÉ : chaque borne a un `hard_max`. Une borne de sécurité doit pouvoir être BAISSÉE,
// jamais RETIRÉE — sans plafond, `GUATX_SOQL_MAX_SQL_BYTES=99999999999999` (valeur d'apparence
// plausible, mesurée comme acceptée) désactivait la protection anti-OOM.
//
// CACHE : seule une valeur VALIDE est mise en cache (lecture unique par processus). Un refus n'est
// PAS verrouillé -> corriger la variable ne demande pas de redémarrer le service. Symétriquement, une
// valeur valide déjà lue reste figée pour la vie du processus.
// ---------------------------------------------------------------------------------------------

/// Plafonds de sûreté (cf. bandeau) : `(défaut, plafond)`. Le plafond du span vaut son défaut — cette
/// borne-là ne peut donc qu'être BAISSÉE.
const LIM_SPAN_SECS: (i64, i64) = (315_360_000, 315_360_000);
const LIM_STAGES: (i64, i64) = (64, 1_024);
const LIM_SQL_BYTES: (i64, i64) = (1_048_576, 16_777_216);
const LIM_TEXT_BYTES: (i64, i64) = (1_048_576, 16_777_216);

/// Analyse d'une borne. FONCTION PURE (la valeur brute est un ARGUMENT, pas une lecture d'environnement)
/// -> testable in-process, contrairement à la lecture cachée. `raw = None` = variable absente = défaut.
pub(crate) fn parse_limit(
    var: &str,
    raw: Option<&str>,
    default: i64,
    hard_max: i64,
) -> Result<i64, String> {
    match raw {
        None => Ok(default),
        Some(v) => match v.trim().parse::<i64>() {
            Ok(n) if n > 0 && n <= hard_max => Ok(n),
            _ => Err(format!(
                "configuration serveur invalide (ce n'est pas votre requête) : la borne de compilation {var} doit être un entier entre 1 et {hard_max}"
            )),
        },
    }
}

/// Lecture d'une borne d'environnement, avec MISE EN CACHE DE LA SEULE VALEUR VALIDE (cf. bandeau).
fn env_limit(
    cell: &'static std::sync::OnceLock<i64>,
    var: &str,
    lim: (i64, i64),
) -> Result<i64, String> {
    if let Some(v) = cell.get() {
        return Ok(*v);
    }
    let v = parse_limit(var, std::env::var(var).ok().as_deref(), lim.0, lim.1)?;
    let _ = cell.set(v);
    Ok(v)
}

/// Borne haute du bucket `timechart span=` (secondes). Cf. bandeau BORNES D'EXPLOITATION.
pub(crate) fn soql_max_span_secs() -> Result<i64, String> {
    static C: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    env_limit(&C, "GUATX_SOQL_MAX_SPAN_SECS", LIM_SPAN_SECS)
}

/// Borne du nombre d'étapes de pipe d'un pipeline. Cf. bandeau BORNES D'EXPLOITATION.
pub(crate) fn soql_max_stages() -> Result<i64, String> {
    static C: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    env_limit(&C, "GUATX_SOQL_MAX_STAGES", LIM_STAGES)
}

/// Borne de la taille (octets) du SQL émis, vérifiée APRÈS CHAQUE étape. Cf. bandeau ci-dessus.
pub(crate) fn soql_max_sql_bytes() -> Result<i64, String> {
    static C: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    env_limit(&C, "GUATX_SOQL_MAX_SQL_BYTES", LIM_SQL_BYTES)
}

/// Borne de la taille (octets) du TEXTE DE REQUÊTE accepté. Cf. bandeau ci-dessus.
pub(crate) fn soql_max_text_bytes() -> Result<i64, String> {
    static C: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    env_limit(&C, "GUATX_SOQL_MAX_TEXT_BYTES", LIM_TEXT_BYTES)
}

pub(crate) fn soql_dur(s: &str) -> Result<i64, String> {
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: i64 = num.parse().map_err(|_| "span invalide".to_string())?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(format!("unité span inconnue : {unit}")),
    };
    // S1 — ARITHMÉTIQUE BORNÉE. `n * mult` débordait i64 depuis du texte de requête : PANIC du thread
    // de compilation (profils avec overflow-checks) ou WRAP NÉGATIF rattrapé par le `if span <= 0` de
    // `compile_timechart`, qui SUBSTITUAIT alors le bucket auto au bucket DEMANDÉ (la requête ne mesure
    // plus ce qu'elle croit mesurer). Les deux faces sont fermées ici : erreur claire, jamais de
    // substitution. Le `<= 0` couvre aussi `span=0` explicite (0 n'est pas un bucket : on refuse au
    // lieu de retomber en silence sur le bucket automatique ; `timechart` SANS `span=` est inchangé).
    let max = soql_max_span_secs()?;
    let secs = n.checked_mul(mult).ok_or_else(|| format!("span hors bornes : {s}"))?;
    if secs <= 0 || secs > max {
        return Err(format!("span hors bornes : {s} (attendu entre 1 s et {max} s)"));
    }
    Ok(secs)
}

/// `in` d'une expression d'`eval` : la suite doit être une LISTE de valeurs entre parenthèses. SQLite,
/// DuckDB et ClickHouse lisent aussi `x IN <table>` : le nom qui suit désigne alors une table de la base,
/// hors de la recherche. ClickHouse le lit encore ainsi à travers les parenthèses (`x IN (<table>)`) : un
/// nom seul dans la liste n'est donc admis que s'il est une colonne en portée. `rest` = ce qui suit `in`.
fn eval_in_list(rest: &[char], cols: &[String]) -> Result<(), String> {
    let text: String = rest.iter().collect();
    let inner = text.trim_start();
    if !inner.starts_with('(') {
        return Err("eval : `in` attend une liste entre parenthèses : `champ in (\"a\", \"b\")`".into());
    }
    let inner = inner.trim_start_matches(|c: char| c == '(' || c.is_whitespace());
    let end = inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(inner.len());
    let (name, after) = inner.split_at(end);
    let alone = after.trim_start().starts_with(')');
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let is_value = matches!(name.to_ascii_lowercase().as_str(), "null" | "true" | "false");
    if alone && is_name && !is_value && !cols.iter().any(|c| c == name) {
        return Err(format!("eval : `in ({name})` : « {name} » n'est pas une colonne en portée ; un texte s'écrit entre guillemets : `in (\"{name}\")`"));
    }
    Ok(())
}

/// Traduit une expression d'`eval` en SQL. Le texte vient de la requête : l'expression rendue doit rester
/// UNE expression, entre les parenthèses que `compile_eval` pose autour d'elle. D'où, en plus des listes
/// de fonctions et de mots refusés :
///  - aucun début ni fin de commentaire SQL (`--`, `/*`, `*/`) formé par des opérateurs voisins : un texte
///    placé dans un commentaire n'est plus un texte pour la base ;
///  - parenthèses équilibrées, sans fermeture en avance ;
///  - un nom collé à un guillemet est refusé (`e"…"`) : la base y lit un préfixe de texte, et DuckDB
///    change alors la lecture des barres obliques inverses ;
///  - `in` suivi d'une liste seulement (`eval_in_list`).
pub(crate) fn soql_expr_sql(expr: &str, json_field: Option<&str>, cols: &[String], d: &dyn Dialect) -> Result<String, String> {
    // Allowlist des fonctions d'eval = la const de complétion EXPOSÉE (source unique de vérité) : la
    // complétion propose EXACTEMENT ce que ce chemin accepte -> aucune dérive possible (cf. SOQL_EVAL_FUNCTIONS).
    const FNS: &[&str] = SOQL_EVAL_FUNCTIONS;
    const DENY_KW: &[&str] = &[
        "select", "from", "where", "union", "intersect", "except", "join", "using", "on", "by",
        "group", "order", "having", "limit", "offset", "with", "as", "into", "values", "exists",
        "pragma", "attach", "detach", "insert", "update", "delete", "drop", "alter", "create",
        "replace", "returning", "vacuum", "reindex", "analyze", "over", "partition", "window", "cast",
    ];
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    let mut depth = 0usize;
    let mut out = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            out.push(' ');
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let q = c;
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != q {
                s.push(chars[i]);
                i += 1;
            }
            if i >= chars.len() {
                return Err("eval : chaîne non terminée".into());
            }
            i += 1;
            // Échappement du littéral `eval` via le DIALECT (`escape_literal`),
            // plus le doublage-quote EN DUR : SQLite/DuckDB émettent byte-identique (soql_esc), mais ClickHouse
            // échappe AUSSI le backslash (`a\` -> `'a\\'`) — sans quoi un backslash final romprait la borne du
            // littéral (injection). Cohérent avec tous les autres chemins de valeur du compilateur.
            out.push('\'');
            out.push_str(&d.escape_literal(&s));
            out.push('\'');
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) {
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                out.push(chars[i]);
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i]);
                i += 1;
            }
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            let is_fn = j < chars.len() && chars[j] == '(';
            let low = id.to_lowercase();
            if matches!(low.as_str(), "and" | "or" | "not" | "in" | "like" | "between" | "is" | "glob" | "null" | "true" | "false") {
                if low == "in" {
                    eval_in_list(&chars[i..], cols)?;
                }
                out.push_str(&low);
            } else if matches!(chars.get(i), Some('\'' | '"')) {
                return Err(format!("eval : « {id} » est collé à un guillemet : séparez-les par un opérateur (`{id} . \"texte\"`)"));
            } else if is_fn {
                if !FNS.contains(&low.as_str()) {
                    return Err(format!("eval : fonction non autorisée : {id}"));
                }
                out.push_str(match low.as_str() {
                    "len" => "length",
                    "if" => "iif",
                    _ => low.as_str(),
                });
            } else if DENY_KW.contains(&low.as_str()) {
                return Err(format!("eval : mot-clé SQL non autorisé : {id}"));
            } else if soql_ident_ok(&id) {
                // LIMITE ASSUMÉE ET MESURÉE — la garde de nom de champ de `table_conds` n'a PAS
                // d'équivalent ici, et ne peut pas en avoir : dans une EXPRESSION, `-` est l'opérateur
                // de soustraction. `search | eval x = foo-bar` rend `(foo-bar)` et
                // `eval x = foo - bar` rend `(foo - bar)` : ces deux SQL ne sont PAS identiques à
                // l'octet (ils ne diffèrent QUE par des blancs — mesuré, cf.
                // `eval_is_the_documented_blind_spot_of_the_field_name_guard`), mais SQLite les compile
                // en le MÊME programme (mesuré : `EXPLAIN SELECT (foo-bar) FROM t` et
                // `EXPLAIN SELECT (foo - bar) FROM t` rendent un bytecode identique, sqlite 3.53.3).
                // L'entrée ne porte donc AUCUNE information qui
                // distingue « nom de champ mal écrit » de « soustraction de deux champs » (`severity-1`
                // est légitime et s'écrit sans blancs). Refuser `a-b` casserait l'arithmétique ; refuser
                // un identifiant inconnu casserait `eval x = dport * 2` sur une clé JSON, qui n'est pas
                // énumérable. Conséquence : un nom de champ mal écrit dans `eval` échoue à l'EXÉCUTION
                // (colonne inexistante) et non à la compilation. Les 16 autres étapes, elles, refusent
                // (cf. `eval_is_the_documented_blind_spot_of_the_field_name_guard`).
                // FIELD FILTERS — CHOKE-POINT DU MASQUE dans `eval`. Résolution d'identifiant CALQUÉE
                // sur `soql_field` (sémantique UNIQUE : eval et projection résolvent un identifiant à
                // l'identique), avec garde stricte de parité mode 0 :
                //  - SAC JSON (`fields`, TOUTE CASSE) : gardé BRUT à la base (source d'extraction des clés)
                //    -> `eval x = fields` le COPIERAIT EN CLAIR dans une colonne aliasée, contournant
                //    `mask_output_bag`. On route par `bag_wrap` (RETIRE les clés masquées du blob, fail-
                //    closed). Comparaison INSENSIBLE À LA CASSE : SQLite plie la casse des noms de colonne,
                //    donc `FIELDS`/`FiElDs`/`substr(FIELDS,…)` se résoudraient QUAND MÊME vers la colonne
                //    brute `fields` — un match sensible à la casse (CVE mask-bypass) les laisserait fuir.
                //    VIDE -> `bag_wrap` = None -> identifiant nu (byte-identique au legacy).
                //  - COLONNE RÉELLE (`src_ip`, …) : DÉJÀ masquée à la projection de BASE (`base_proj_col`)
                //    -> émise BRUTE ici (pas de re-masquage : un hash de hash serait faux). Mode 0 identique.
                //  - IDENTIFIANT INCONNU (clé JSON pure, variante de casse, champ absent) : au lieu d'un
                //    ÉCHO SQL BRUT (qui pouvait se résoudre vers une colonne masquée brute — CLASSE entière
                //    du bypass, pas juste `fields`), on l'extrait du sac comme `soql_field` :
                //    `d.json_extract(jf,'$.<id>')` + masque éventuel (NULL pour une clé absente : bénin).
                //    STRICTEMENT NO-OP EN MODE 0 : gardé par `mask_active()` — sans aucun masque actif on
                //    émet l'identifiant nu legacy (byte-identique ; parité différentielle intacte). Le
                //    json_extract ne s'ACTIVE que lorsqu'un masque existe, donc jamais en mode 0.
                match json_field {
                    Some(jf) if id.eq_ignore_ascii_case(jf) && cols.iter().any(|c| c.eq_ignore_ascii_case(jf)) => {
                        out.push_str(&bag_wrap(&soql_qid(jf)).unwrap_or_else(|| id.clone()));
                    }
                    _ if cols.iter().any(|c| *c == id) => out.push_str(&id),
                    Some(jf) if mask_active() && cols.iter().any(|c| c == jf) => {
                        let base = d.json_extract(jf, &id);
                        out.push_str(&mask_wrap(&base, &id).unwrap_or(base));
                    }
                    _ => out.push_str(&id),
                }
            } else {
                return Err(format!("eval : identifiant invalide : {id}"));
            }
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        match two.as_str() {
            "==" => {
                out.push('=');
                i += 2;
                continue;
            }
            "!=" | "<>" | "<=" | ">=" => {
                out.push_str(&two);
                i += 2;
                continue;
            }
            _ => {}
        }
        if matches!((out.chars().next_back(), c), (Some('-'), '-') | (Some('/'), '*') | (Some('*'), '/')) {
            return Err(format!("eval : suite d'opérateurs non lue : « {}{c} » (pour soustraire un négatif, écrivez `a - (-1)`)", out.chars().next_back().unwrap_or(' ')));
        }
        match c {
            '+' | '-' | '*' | '/' | '%' | '(' | ')' | ',' | '<' | '>' | '=' => {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.checked_sub(1).ok_or("eval : parenthèse fermante sans ouvrante")?;
                    }
                    _ => {}
                }
                out.push(c);
                i += 1;
            }
            '.' => {
                out.push_str(" || ");
                i += 1;
            }
            _ => return Err(format!("eval : caractère non autorisé : '{c}'")),
        }
    }
    if depth > 0 {
        return Err("eval : parenthèse ouvrante sans fermante".into());
    }
    Ok(out)
}

/// Découpe sur les pipes de PREMIER niveau : ignore les `|` dans les crochets `[ ... ]` ET dans un
/// texte entre guillemets doubles. PUBLIC : Plume en dépend (route de rollup, imputation de source,
/// colle GXQL, lien de recherche des alertes, planificateur froid).
///
/// LES GUILLEMETS. Même sémantique que `soql_tokenize_marked` : `"` bascule l'état, sans échappement.
/// Entre guillemets, tout caractère est du TEXTE : une barre n'y coupe pas, un crochet n'y compte pas
/// (`search url=~"a|b" | stats count` = deux étapes, `search message="a]b" | stats count` aussi). Avant,
/// la barre d'une valeur devenait une frontière d'étape et la recherche lisait autre chose que la
/// valeur tapée. Sur une entrée SANS guillemet, le résultat est celui de toujours, à l'octet.
///
/// SAUF DANS UNE ÉTAPE `rex`. `compile_rex` ne passe pas par le tokenizer : il lit le texte BRUT de son
/// motif, une expression régulière où `\"` est un guillemet du motif (`rex message "user=\"(?<u>[^\"]+)\""`,
/// la forme qui extrait une valeur entre guillemets). Dans cette étape — et elle seule —, entre
/// guillemets, une barre oblique inverse échappe le caractère suivant : `\"` ne ferme pas, `\\` est
/// une barre oblique inverse. Lu avec la bascule nue, `\"` fermait le texte, et la requête était
/// refusée pour un guillemet non fermé qui l'était, ou coupée sur une barre du motif. HORS `rex`, rien
/// ne change : `search message="C:\dir\"` est une valeur qui finit par une barre oblique inverse, comme
/// le tokenizer la lit. Une étape `rex` est une étape dont le premier mot est EXACTEMENT `rex` (le mot
/// de commande tel que `compile_depth` le reconnaît, même casse) et qui n'est pas la première étape de
/// son niveau (la première est la base) ; à tout niveau de crochets (`append [search | rex …]` aussi).
///
/// UN GUILLEMET NON FERMÉ : le reste du texte appartient à l'étape où il s'ouvre (aucune étape n'est
/// fabriquée à partir de ce qui suit). Cette fonction ne peut pas refuser sans changer de signature :
/// le refus est porté par `soql_split_pipes_checked`, que la compilation appelle.
pub fn soql_split_pipes(s: &str) -> Vec<String> {
    split_pipes_scan(s).0
}

/// Découpage de la COMPILATION : celui de `soql_split_pipes`, plus le refus d'un guillemet non fermé.
/// Un `"` ouvert jusqu'à la fin ne délimite rien : lire la requête quand même, ce serait deviner où
/// l'utilisateur voulait le refermer.
pub(crate) fn soql_split_pipes_checked(s: &str) -> Result<Vec<String>, String> {
    match split_pipes_scan(s) {
        (_, Some(pos)) => Err(format!(
            "guillemet non fermé : le « \" » à l'octet {pos} ouvre un texte qui ne se referme pas avant la fin de la requête ; fermez-le (`champ=\"valeur\"`), ou retirez-le"
        )),
        (stages, None) => Ok(stages),
    }
}

/// L'étape en cours à UN niveau de crochets (0 = la requête, 1 = une sous-recherche `[ … ]`…).
#[derive(Clone, Copy, Default)]
struct PipeLevel {
    /// Une étape NON VIDE a déjà été vue à ce niveau : la suivante n'est plus la base.
    seen: bool,
    /// L'étape en cours porte un caractère non blanc.
    nonblank: bool,
    /// L'étape en cours est une étape `rex` (voir `soql_split_pipes`).
    rex: bool,
}

/// Le premier mot de l'étape qui commence au début de `rest`, borné comme `split_whitespace` le borne
/// dans `compile_depth` (la barre qui la termine aussi).
fn stage_first_word(rest: &str) -> &str {
    let rest = rest.trim_start();
    let end = rest.find(|c: char| c.is_whitespace() || c == '|').unwrap_or(rest.len());
    &rest[..end]
}

/// Le découpage, et l'octet du guillemet resté ouvert à la fin (`None` si tous sont fermés).
fn split_pipes_scan(s: &str) -> (Vec<String>, Option<usize>) {
    let (mut out, mut depth, mut cur) = (Vec::new(), 0i32, String::new());
    let mut open_quote: Option<usize> = None;
    // Entre guillemets dans une étape `rex` : le caractère précédent était une barre oblique inverse.
    let mut escaped = false;
    // Un niveau par profondeur de crochets POSITIVE ; un `]` orphelin (profondeur négative) ne porte
    // aucune étape reconnue, comme à la compilation où sa barre ne coupe rien.
    let mut levels: Vec<PipeLevel> = vec![PipeLevel::default()];
    for (i, c) in s.char_indices() {
        let lvl = usize::try_from(depth).ok().and_then(|d| levels.get_mut(d));
        if open_quote.is_some() {
            if escaped {
                escaped = false;
            } else if c == '\\' && lvl.is_some_and(|l| l.rex) {
                escaped = true;
            } else if c == '"' {
                open_quote = None;
            }
            cur.push(c);
            continue;
        }
        if let Some(l) = lvl {
            if c == '|' {
                // Frontière d'étape À CE NIVEAU (à la profondeur 0 elle coupe, plus bas elle reste dans le
                // texte de la sous-recherche, que `compile_depth` redécoupera).
                l.seen |= l.nonblank;
                l.nonblank = false;
                l.rex = l.seen && stage_first_word(&s[i + 1..]) == "rex";
            } else if !c.is_whitespace() {
                l.nonblank = true;
            }
        }
        match c {
            '"' => { open_quote = Some(i); cur.push(c); }
            '[' => {
                depth += 1;
                if let Ok(d) = usize::try_from(depth) {
                    levels.resize(levels.len().max(d + 1), PipeLevel::default());
                    levels[d] = PipeLevel::default();
                }
                cur.push(c);
            }
            ']' => { depth -= 1; cur.push(c); }
            '|' if depth == 0 => { out.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    (out.into_iter().filter(|s| !s.is_empty()).collect(), open_quote)
}

pub(crate) fn soql_bracket(stage: &str) -> Result<String, String> {
    let start = stage.find('[').ok_or_else(|| "crochet '[' manquant (ex: append [search ...])".to_string())?;
    let end = stage.rfind(']').ok_or_else(|| "crochet ']' manquant".to_string())?;
    if end <= start + 1 {
        return Err("sous-recherche vide".into());
    }
    Ok(stage[start + 1..end].trim().to_string())
}

pub(crate) fn soql_proj(target: &[String], have: &[String]) -> String {
    let items: Vec<String> = target
        .iter()
        .map(|c| if have.iter().any(|h| h == c) { soql_qid(c) } else { format!("NULL AS {}", soql_qid(c)) })
        .collect();
    format!("SELECT {}", items.join(", "))
}

pub(crate) fn parse_value_filter(tok: &str) -> Option<(&'static str, f64)> {
    let rest = tok.strip_prefix("value")?;
    for (pat, sqlop) in [(">=", ">="), ("<=", "<="), ("!=", "<>"), ("=", "="), (">", ">"), ("<", "<")] {
        if let Some(num) = rest.strip_prefix(pat) {
            if let Ok(f) = num.trim().parse::<f64>() {
                return Some((sqlop, f));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// LA GRAMMAIRE DE LA CLAUSE `in` N'EST DÉCRITE QU'ICI — MESURÉ, PAS AFFIRMÉ.
//
// Ce test vit DANS `helpers` parce que la regex est PRIVÉE et doit le rester : c'est cette privauté
// qui interdit à tout appelant de lire un fragment de jeton. `#[cfg(test)]` ne compile rien dans la
// bibliothèque et n'ouvre aucune visibilité à un autre module.
// ---------------------------------------------------------------------------------------------
#[cfg(test)]
mod grammar_named_once {
    use super::*;

    /// DEUX alphabets, TOUS les assemblages jusqu'à une longueur donnée — aucun cas choisi à la main :
    ///  - le premier ne contient que des atomes UTILES à la grammaire : il est DENSE en vraies clauses ;
    ///  - le second est LARGE (guillemet, négation, et un délimiteur ÉTRANGER `{`/`}` que le code ne
    ///    nomme nulle part) : il est peu dense mais explore ce que la grammaire ne connaît pas.
    const CORPORA: [(&[&str], u32); 2] = [
        (&["a", " ", "in", ",", "(", ")"], 7),
        (&["a", " ", "in", "not", ",", "\"", "(", ")", "{", "}"], 5),
    ];

    /// Engendre les formes SANS les matérialiser (compte en base N sur l'alphabet) : l'empreinte
    /// mémoire du test est celle d'UNE forme, pas des 447 034.
    fn for_each_form(mut f: impl FnMut(&str)) {
        let mut buf = String::new();
        for (alpha, maxlen) in CORPORA {
            let n = alpha.len() as u64;
            for len in 0..=maxlen {
                for mut idx in 0..n.pow(len) {
                    buf.clear();
                    for _ in 0..len {
                        buf.push_str(alpha[(idx % n) as usize]);
                        idx /= n;
                    }
                    f(&buf);
                }
            }
        }
    }

    #[test]
    fn the_grammar_is_read_from_one_place_and_the_perf_gate_follows_it() {
        // DEUX PROPRIÉTÉS, UN SEUL PARCOURS (le parcours est le coût, pas les assertions) :
        //
        // (1) ÉQUIVALENCE. La regex est désormais CONSTRUITE à partir de `IN_LIST_OPEN`/`IN_LIST_CLOSE`
        //     au lieu d'être écrite en dur. Elle n'est PAS identique à l'octet à la littérale de v0.2.0
        //     (`regex::escape` rend `[^\(\)]` là où elle écrivait `[^()]`) — ce qui est épinglé ici est
        //     plus fort : sur TOUTES les formes engendrées, les deux rendent LES MÊMES CAPTURES.
        //
        // (2) LE GATE SUIT LA GRAMMAIRE. Tout texte que la regex reconnaît OUVRE le gate de perf. Le
        //     gate ne peut donc jamais faire SAUTER une clause réelle, et il n'a plus à répéter le
        //     délimiteur pour cela : il le LIT là où la grammaire est décrite. Avant, `(` était nommé
        //     une SECONDE fois dans `table_conds` et les deux pouvaient diverger.
        let historic = regex::Regex::new(r"(?i)([^\s]+)\s+(not\s+)?(in)\s*(\()([^()]*)\)").unwrap();
        let (mut forms, mut seen) = (0u64, 0u64);
        for_each_form(|w| {
            forms += 1;
            let g = |c: regex::Captures| -> Vec<Option<String>> {
                (0..=5).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect()
            };
            match (in_clause_re().captures(w), historic.captures(w)) {
                (None, None) => {}
                (Some(x), Some(y)) => {
                    seen += 1;
                    assert_eq!(g(x), g(y), "captures divergentes sur {w:?}");
                    assert!(in_prepass_possible(w), "le gate saute une clause reconnue : {w:?}");
                }
                _ => panic!("la reconnaissance a changé sur {w:?}"),
            }
        });
        // Les deux chiffres sont MESURÉS : ils font échouer le test si le corpus rétrécit en silence
        // ou s'il cesse de contenir de vraies clauses (un test qui passe à vide ne prouve rien).
        assert_eq!(forms, 447_034, "l'alphabet ou la longueur ont changé sans le dire");
        assert_eq!(seen, 1_139, "le nombre de clauses reconnues a changé");
    }
}
