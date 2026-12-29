//! LECTURES OPTIONNELLES DU LANGAGE, posées par le `Schema` : `with_boolean_filters` (`OR`, `AND`, `NOT`,
//! parenthèses), `with_hyphenated_fields` (`user-agent=curl`), `with_fulltext_index` (termes libres par FTS5).
//!
//! MÉTHODE — PAR EXÉCUTION, comme `unread_forms_refused.rs` : chaque requête est compilée, son SQL EXÉCUTÉ
//! par le module `sqlite3` de `python3` (`GUATX_CORE_PYTHON3`), et ce sont les LIGNES qui sont comparées.
//! Sans moteur, la suite ÉCHOUE ; `GUATX_CORE_DIFFERENTIEL_FACULTATIF=1` l'autorise explicitement.
//!
//! OPTION ÉTEINTE : `unread_forms_refused.rs` et `plume_parity.rs` tiennent les refus et le SQL d'origine.

use guatx_core::soql::{compile, FullTextIndex, FullTextTokens, KnowledgeSet, FieldMaskSet, MaskAction, Schema};
use std::io::Write;
use std::process::{Command, Stdio};

/// (ts, host, message, sac JSON).
const LIGNES: &[(i64, &str, &str, &str)] = &[
    (1, "h1", "login ok", r#"{"user":"bob","user-agent":"curl","nb-octets":"10"}"#),
    (2, "h2", "login failed", r#"{"user":"eve","user-agent":"wget","nb-octets":"9"}"#),
    (3, "h1", "logout", "{}"),
    (4, "h3", "sleep(5) OR 1", r#"{"user":"bob"}"#),
    (5, "h2", "Login OK", r#"{"user":"root"}"#),
];

const PY: &str = r#"
import re, sqlite3, sys
setup, qs = sys.stdin.read().split("\n-- REQUETES\n")
con = sqlite3.connect(":memory:")
con.create_function("regexp", 2, lambda p, x: x is not None and re.search(p, str(x)) is not None)
con.executescript(setup)
for q in qs.split("\n-- SUIVANTE\n"):
    try:
        print(",".join("|".join("" if v is None else str(v) for v in r) for r in sorted(con.execute(q).fetchall(), key=str)))
    except sqlite3.Error as e:
        print("ERREUR %s" % e)
"#;

/// Exécute chaque SQL ; rend une ligne de texte par requête (`a|b,c|d`), ou `None` sans moteur autorisé.
fn executer(sqls: &[String]) -> Option<Vec<String>> {
    executer_sur(sqls, "")
}

/// Comme `executer`, après `plus` (tables et lignes de plus).
fn executer_sur(sqls: &[String], plus: &str) -> Option<Vec<String>> {
    let py = std::env::var("GUATX_CORE_PYTHON3").unwrap_or_else(|_| "python3".to_string());
    let ok = Command::new(&py).args(["-I", "-c", "import sqlite3"]).output().map(|o| o.status.success()).unwrap_or(false);
    if !ok {
        assert!(std::env::var("GUATX_CORE_DIFFERENTIEL_FACULTATIF").is_ok(), "exécution impossible : `{py}` (module sqlite3) absent");
        return None;
    }
    let esc = |v: &str| format!("'{}'", v.replace('\'', "''"));
    let mut script = String::from("CREATE TABLE event(id INTEGER PRIMARY KEY, ts INTEGER, host TEXT, source TEXT, category TEXT, severity INTEGER, src_ip TEXT, dst_ip TEXT, url TEXT, xff TEXT, message TEXT, fields TEXT, dedup TEXT, env_id TEXT);\n");
    for (ts, host, message, bag) in LIGNES {
        script.push_str(&format!(
            "INSERT INTO event(id,ts,host,source,severity,message,fields,env_id) VALUES({ts},{ts},{},'web',{ts},{},{},'prod');\n",
            esc(host), esc(message), esc(bag)
        ));
    }
    script.push_str(plus);
    script.push_str("\n-- REQUETES\n");
    script.push_str(&sqls.join("\n-- SUIVANTE\n"));
    let mut p = Command::new(py).args(["-I", "-c", PY]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("moteur");
    p.stdin.take().expect("stdin").write_all(script.as_bytes()).expect("script");
    let out = p.wait_with_output().expect("sortie");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let rendu: Vec<String> = String::from_utf8(out.stdout).expect("UTF-8").lines().map(str::to_string).collect();
    assert_eq!(rendu.len(), sqls.len());
    Some(rendu)
}

/// Vérifie `(requête, lignes attendues)` sous `schema`, en une seule exécution.
fn lignes(schema: &Schema, cas: &[(&str, &str)]) {
    let sqls: Vec<String> = cas.iter().map(|(q, _)| compile(q, schema).unwrap_or_else(|e| panic!("`{q}` refusé : {e}")).sql).collect();
    let Some(vu) = executer(&sqls) else { return };
    let ecarts: Vec<String> = cas
        .iter()
        .zip(&vu)
        .zip(&sqls)
        .filter(|(((_, veut), vu), _)| veut != vu)
        .map(|(((q, veut), vu), sql)| format!("`{q}`\n  attendu {veut}\n  obtenu  {vu}\n  {sql}"))
        .collect();
    assert!(ecarts.is_empty(), "{}", ecarts.join("\n"));
}

fn refus(schema: &Schema, cas: &[(&str, &str)]) {
    for (q, motif) in cas {
        match compile(q, schema) {
            Ok(c) => panic!("`{q}` a compilé : {}", c.sql),
            Err(e) => assert!(e.contains(motif), "`{q}` : attendu « {motif} », obtenu « {e} »"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// OR, AND, NOT, PARENTHÈSES.
// ---------------------------------------------------------------------------------------------

fn logique() -> Schema {
    Schema::events().with_boolean_filters(true)
}

#[test]
fn search_lit_or_and_not_et_les_parentheses() {
    lignes(&logique(), &[
        ("search host=h1 OR host=h3 | table ts", "1,3,4"),
        ("search host=h1 AND user=bob | table ts", "1"),
        ("search (host=h1 OR host=h2) login | table ts", "1,2,5"),
        ("search host=h3 OR (host=h2 failed) | table ts", "2,4"),
        ("search ( host = h1 OR host = h2 ) user=bob | table ts", "1"),
        // NOT garde les lignes où le champ est absent (ts 3 n'a pas d'utilisateur).
        ("search NOT user=bob | table ts", "2,3,5"),
        ("search NOT (host=h1 OR user=root) | table ts", "2,4"),
        ("search NOT(host=h1 OR user=root) | table ts", "2,4"),
        ("search NOT NOT host=h1 | table ts", "1,3"),
        ("search login NOT host=h2 | table ts", "1"),
        // Clauses `in`, dont les parenthèses ne groupent pas.
        ("search host in (h1, h3) OR user=root | table ts", "1,3,4,5"),
        ("search (host in (h1,h3) OR user=root) login | table ts", "1,5"),
        ("search NOT host in (h1,h3) | table ts", "2,5"),
        ("search (host not in (h1) user in (bob)) OR ts=2 | table ts", "2,4"),
        // `*` : toutes les lignes.
        ("search * OR host=h1 | table ts", "1,2,3,4,5"),
        ("search NOT * | table ts", ""),
        ("search (* host=h1) | table ts", "1,3"),
        // Ce qui reste du texte.
        ("search sleep(5) OR host=h2 | table ts", "2,4,5"),
        (r#"search "OR" (host=h3 OR host=h1) | table ts"#, "4"),
        (r#"search (host=~"^h(1|2)$" user=eve) | table ts"#, "2"),
        ("search (host=~^(h2)$ user=eve) | table ts", "2"),
        // Sous-recherche et étape `where`.
        ("search host=h3 | table ts | append [search host=h1 OR user=eve | table ts]", "1,2,3,4"),
        ("search | where host=h1 or user=eve | table ts", "1,2,3"),
        ("search | where (host=h1 OR host=h2) and not user=bob | table ts", "2,3,5"),
        ("search | where not (host in (h1) or ts > 4) | table ts", "2,4"),
        (r#"search | where host =~ "^h(1|3)$" and user=bob | table ts"#, "1,4"),
        ("search | where message = noir or blanc | table ts", ""),
    ]);
}

#[test]
fn ce_qui_est_ambigu_ou_incomplet_est_refuse() {
    refus(&logique(), &[
        ("search host=h1 login OR host=h2", "ET et OU au même niveau"),
        ("search host=h1 OR host=h2 AND user=bob", "ET et OU au même niveau"),
        ("search | where host=h1 or host=h2 and user=bob", "ET et OU au même niveau"),
        ("search host=h1 OR", "un terme est attendu"),
        ("search OR host=h1", "opérateur sans terme : « OR »"),
        ("search host=h1 OR AND host=h2", "opérateur sans terme : « AND »"),
        ("search NOT", "un terme est attendu"),
        ("search ()", "groupe vide"),
        ("search (host=h1", "parenthèse non fermée"),
        ("search host=h1)", "parenthèse fermante sans ouvrante"),
        ("search (host=h1)login", "parenthèse mal placée"),
        ("search host=h1 or host=h2", "écrivez `OR`"),
        ("search host=h1 or host in (h2)", "écrivez `OR`"),
        ("search host=h1 OR in (h2)", "opérateur sans terme"),
        ("search host= user in (bob) OR host=h1", "opérateur sans valeur"),
        ("search (foo.bar=1 OR host=h1)", "champ invalide dans le filtre : foo.bar"),
        ("search | where host =~ (h1 or user=bob", "parenthèse non fermée"),
        // Un message de refus de la lecture de base ne dépend pas de l'option.
        ("search host=h1 | where (host=h1) user=bob", "champ invalide"),
    ]);
    let profond = |n: usize| format!("search {}host=h1{}", "(".repeat(n), ")".repeat(n));
    assert!(compile(&profond(30), &logique()).is_ok());
    assert!(compile(&profond(20_000), &logique()).is_err_and(|e| e.contains("trop imbriquées")));
    let nots = format!("search {}host=h1", "NOT ".repeat(20_000));
    assert!(compile(&nots, &logique()).is_err_and(|e| e.contains("trop imbriquées")));
    let w = format!("search | where {}host=h1{}", "(".repeat(20_000), ")".repeat(20_000));
    assert!(compile(&w, &logique()).is_err_and(|e| e.contains("trop imbriquées")));
}

#[test]
fn sans_operateur_ni_groupement_le_sql_est_celui_de_la_lecture_de_base() {
    for q in [
        "search", "search *", "search host=h1 login", "search host in (a, b) user=bob", "search sleep(5)", "search f(x) \"(root)\"",
        "search a = 1 b=~(?i)^x$", "search \"OR\"", "search or", "search pile ou face or rien", "search \"\" host=h1",
        "search | where host=h1", "search | where count in (1,2)", "search | where t = noir or blanc", "metric node_load1 job=api",
    ] {
        let sql = |s: &Schema| compile(q, s).map(|c| c.sql);
        assert_eq!(sql(&logique()), sql(&Schema::events()), "`{q}`");
        assert!(sql(&logique()).is_ok(), "`{q}`");
    }
    // La portée ne déborde pas sur la compilation suivante du même thread, même après une erreur.
    assert!(compile("search (host=h1", &logique()).is_err());
    assert!(compile("search host=h1 OR host=h2", &Schema::events()).is_err());
}

/// Un OU ne sort ni du filtre d'environnement, ni du filtre de lignes, ni des bornes de temps ; un masque
/// refuse la sonde où qu'elle soit écrite.
#[test]
fn un_ou_ne_contourne_aucun_filtre_obligatoire() {
    let borne = logique().with_env(Some("autre"));
    lignes(&borne, &[("search host=h1 OR host=h2 | table ts", ""), ("search NOT host=h1 | table ts", ""), ("search * OR host=h1 | table ts", "")]);
    let lignes_permises = logique().with_row_filter("id", &[2, 3]);
    lignes(&lignes_permises, &[("search host=h1 OR host=h2 | table ts", "2,3"), ("search NOT user=eve | table ts", "3")]);
    let mut m = FieldMaskSet::new();
    m.insert("user", MaskAction::Mask);
    m.insert("message", MaskAction::Deny);
    let masque = logique().with_masks(m);
    refus(&masque, &[
        ("search host=h1 OR user=bob", "champ masqué"),
        ("search NOT (host=h1 OR user in (bob))", "champ masqué"),
        ("search NOT login", "recherche plein-texte interdite"),
        ("search host=h1 OR fields=~bob", "filtrage interdit sur le sac"),
    ]);
}

/// Un type d'événement se compose : son filtre est un seul terme, quel que soit ce qu'il contient.
#[test]
fn un_type_d_evenement_reste_un_seul_terme() {
    let mut ko = KnowledgeSet::new();
    ko.add_eventtype("acces", "host=h1 OR host=h2");
    lignes(&logique().with_knowledge(ko), &[
        ("search eventtype=acces login | table ts", "1,2,5"),
        ("search NOT eventtype=acces | table ts", "4"),
        ("search eventtype=acces OR user=bob | table ts", "1,2,3,4,5"),
    ]);
}

/// DIFFÉRENTIEL : des arbres booléens tirés au sort, évalués ligne à ligne ici, puis par SQLite à travers
/// `search` et à travers `where`.
#[test]
fn arbres_tires_au_sort() {
    type Pred = (&'static str, fn(usize) -> bool);
    const P: &[Pred] = &[
        ("host=h1", |i| LIGNES[i].1 == "h1"),
        ("host in (h2, h3)", |i| LIGNES[i].1 != "h1"),
        ("user=bob", |i| LIGNES[i].3.contains("bob")),
        ("user not in (bob)", |i| LIGNES[i].3.contains("user") && !LIGNES[i].3.contains("bob")),
        ("ts>3", |i| LIGNES[i].0 > 3),
        (r#"message=~"^log(in|out)""#, |i| LIGNES[i].2.starts_with("log")),
    ];
    struct Tirage(u64);
    impl Tirage {
        fn n(&mut self, max: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % max
        }
        /// Rend (texte, valeur par ligne). Chaque sous-arbre composé est parenthésé.
        fn arbre(&mut self, fond: u32) -> (String, Vec<bool>) {
            let (t, v) = match self.n(if fond == 0 { 1 } else { 4 }) {
                0 => {
                    let (t, f) = P[self.n(P.len() as u64) as usize];
                    (t.to_string(), (0..LIGNES.len()).map(f).collect())
                }
                1 => {
                    let (t, v) = self.arbre(fond - 1);
                    return (format!("NOT {t}"), v.iter().map(|b| !b).collect());
                }
                k => {
                    let (a, b, c) = (self.arbre(fond - 1), self.arbre(fond - 1), self.arbre(fond - 1));
                    let mot = if k == 2 { "OR" } else { "AND" };
                    let v = (0..LIGNES.len()).map(|i| if k == 2 { a.1[i] || b.1[i] || c.1[i] } else { a.1[i] && b.1[i] && c.1[i] }).collect();
                    (format!("({} {mot} {} {mot} {})", a.0, b.0, c.0), v)
                }
            };
            (t, v)
        }
    }
    let mut g = Tirage(7);
    let mut cas: Vec<(String, String)> = Vec::new();
    for _ in 0..250 {
        let (t, v) = g.arbre(3);
        let veut: Vec<String> = v.iter().zip(LIGNES).filter(|(b, _)| **b).map(|(_, l)| l.0.to_string()).collect();
        cas.push((format!("search {t} | table ts"), veut.join(",")));
        cas.push((format!("search | where {t} | table ts"), veut.join(",")));
    }
    let refs: Vec<(&str, &str)> = cas.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    lignes(&logique(), &refs);
}

// ---------------------------------------------------------------------------------------------
// NOMS DE CHAMP À TIRETS.
// ---------------------------------------------------------------------------------------------

fn tirets() -> Schema {
    Schema::events().with_hyphenated_fields(true)
}

#[test]
fn un_nom_a_tirets_se_lit_partout_ou_une_etape_prend_un_champ() {
    lignes(&tirets(), &[
        ("search user-agent=curl | table ts", "1"),
        ("search user-agent = curl | table ts", "1"),
        ("search user-agent in (curl, wget) | table ts", "1,2"),
        ("search user-agent=~^w | table ts,user-agent", "2|wget"),
        ("search nb-octets>9 | table ts", "1"), // comparaison NUMÉRIQUE, pas textuelle
        ("search | where user-agent=curl | table ts", "1"),
        ("search | where user-agent in (wget) | table ts", "2"),
        ("search ts<3 | stats count by user-agent", "curl|1,wget|1"),
        ("search ts<3 | stats sum(nb-octets) by host", "h1|10,h2|9"),
        ("search ts<3 | fields ts,user-agent | sort -user-agent | head 1", "2|wget"),
        ("search ts<3 | top 5 user-agent", "curl|1,wget|1"),
        ("search ts<3 | dedup user-agent | table ts", "1,2"),
        ("search ts<3 | eventstats dc(user-agent) | table ts,dc", "1|2,2|2"),
        ("search ts<3 | rename user-agent as ua | eval maj = upper(ua) | table maj", "CURL,WGET"),
        ("search ts<3 | rename host as nom-d-hote | table nom-d-hote", "h1,h2"),
        ("search user=eve | table user-agent,ts | join user-agent [search | stats count by user-agent]", "wget|2|1"),
        // Le texte reste du texte : phrase guillemetée, terme sans opérateur, soustraction d'`eval`.
        (r#"search "user-agent=curl" | table ts"#, ""),
        ("search log-in | table ts", ""),
        ("search ts=5 | eval x = ts-severity | table x", "0"),
    ]);
    refus(&tirets(), &[
        ("search user-=a", "champ invalide dans le filtre : user-"),
        ("search http.status=1", "champ invalide dans le filtre : http.status"),
        ("search | table a-", "champ invalide"),
        ("search | table -a", "champ invalide"),
        ("search | lookup ma-table host", "nom de table invalide"),
        ("search | eval a-b = 1", "nom de champ invalide"),
    ]);
    // Éteinte, l'option laisse le refus d'origine, mot pour mot ; le SQL des autres requêtes est le même.
    refus(&Schema::events(), &[("search user-agent=curl", "(un nom de champ n'accepte que lettres, chiffres et « _ » ;")]);
    for q in ["search \"user-agent=curl\"", "search \"foo-bar\"=1", "search \"foo-bar\" = 1", "search rate-limit x", "search 2026-07-25T10:00:00", "search | sort -ts"] {
        assert_eq!(compile(q, &tirets()).map(|c| c.sql), compile(q, &Schema::events()).map(|c| c.sql), "`{q}`");
    }
}

#[test]
fn un_nom_a_tirets_se_masque_comme_un_autre() {
    let mut m = FieldMaskSet::new();
    m.insert("user-agent", MaskAction::Mask);
    let s = tirets().with_boolean_filters(true).with_masks(m);
    refus(&s, &[("search user-agent=curl", "champ masqué"), ("search host=h1 OR user-agent in (curl)", "champ masqué")]);
    lignes(&s, &[
        ("search ts<3 | table user-agent", "***,***"),
        ("search ts=1 | table fields", r#"{"user":"bob","nb-octets":"10"}"#),
    ]);
}

// ---------------------------------------------------------------------------------------------
// TERMES LIBRES PAR L'INDEX PLEIN TEXTE.
// ---------------------------------------------------------------------------------------------

/// Les tables FTS5 de l'essai : (nom, option `tokenize`, genre déclaré au schéma). `fts_defaut` est le DDL
/// d'une table sans option.
const INDEX: &[(&str, &str, FullTextTokens)] = &[
    ("fts_defaut", "", FullTextTokens::Words { token_chars: "" }),
    ("fts_mots", r#", tokenize="unicode61 remove_diacritics 2 tokenchars '_-.:/@'""#, FullTextTokens::Words { token_chars: "_-.:/@" }),
    ("fts_tri", ", tokenize='trigram'", FullTextTokens::Trigram),
];

fn avec_index(k: usize) -> Schema {
    let (table, _, tokens) = INDEX[k];
    Schema::events().with_boolean_filters(true).with_fulltext_index(FullTextIndex {
        table: table.into(),
        column: "message".into(),
        row_key: "id".into(),
        tokens,
    })
}

/// DIFFÉRENTIEL : des messages et des termes tirés d'un même alphabet piégeux (mots collés, casse, accents
/// précomposés et combinés, jokers de `LIKE`, guillemets, séparateurs, `İ`), chaque terme étant le plus souvent une
/// TRANCHE d'un message. Avec l'index et sans, mêmes lignes.
#[test]
fn l_index_plein_texte_ne_change_aucune_ligne() {
    const MOTS: &[&str] = &[
        "login", "Login", "fail", "failed", "10.0.0.5", "/etc/passwd", "a_b", "50%", "Zoé", "Zoe\u{301}", "it's", "\\", "x-y", "user@host",
        "::1", "İSTANBUL", "ß", "é", "K", "\u{212a}elvin", "日本語", "f(x)", "*", "AND", "NEAR", "^", "+", "a", "ok", "\t",
    ];
    const LIENS: &[&str] = &[" ", "", "=", "/", "\"", ", ", "-", "."];
    let mut etat = 11u64;
    let mut n = move |max: usize| {
        etat = etat.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (etat >> 33) as usize % max
    };
    let mut messages: Vec<String> = Vec::new();
    for _ in 0..300 {
        let mut m = String::new();
        for _ in 0..1 + n(6) {
            m.push_str(MOTS[n(MOTS.len())]);
            m.push_str(LIENS[n(LIENS.len())]);
        }
        messages.push(m);
    }
    let mut plus = String::new();
    for (i, m) in messages.iter().enumerate() {
        plus.push_str(&format!("INSERT INTO event(id,ts,message,fields) VALUES({0},{0},'{1}','{{}}');\n", 100 + i, m.replace('\'', "''")));
    }
    for (table, tokenize, _) in INDEX {
        plus.push_str(&format!(
            "CREATE VIRTUAL TABLE {table} USING fts5(message, source, category, content='event', content_rowid='id'{tokenize});\nINSERT INTO {table}({table}) VALUES('rebuild');\n"
        ));
    }
    let mut termes: Vec<String> = Vec::new();
    while termes.len() < 500 {
        let m: Vec<char> = messages[n(messages.len())].chars().filter(|c| *c != '"').collect();
        if m.is_empty() {
            continue;
        }
        let (a, l) = (n(m.len()), 1 + n(14));
        let t: String = m[a..(a + l).min(m.len())].iter().collect();
        // Entre guillemets : un terme, quoi qu'il contienne ; un `=` en ferait un filtre de champ.
        if t.contains(['=', ':', '<', '>', '~', '!']) || t == "*" {
            continue;
        }
        termes.push(if n(3) == 0 { t.to_uppercase() } else { t });
    }
    let requete = |t: &str, i: usize| match i % 3 {
        0 => format!("search \"{t}\" | stats list(ts)"),
        1 => format!("search NOT \"{t}\" | stats list(ts)"),
        _ => format!("search \"{t}\" OR host=h1 | stats list(ts)"),
    };
    let sans = Schema::events().with_boolean_filters(true);
    let mut sqls: Vec<String> = Vec::new();
    for (i, t) in termes.iter().enumerate() {
        sqls.push(compile(&requete(t, i), &sans).expect("compile").sql);
        for k in 0..INDEX.len() {
            sqls.push(compile(&requete(t, i), &avec_index(k)).expect("compile").sql);
        }
    }
    let Some(vu) = executer_sur(&sqls, &plus) else { return };
    let pas = 1 + INDEX.len();
    let trier = |s: &str| -> Vec<String> {
        assert!(!s.starts_with("ERREUR"), "{s}");
        let mut v: Vec<String> = s.split(',').map(str::to_string).collect();
        v.sort();
        v
    };
    let (mut servis, mut trouves) = ([0usize; 3], 0usize);
    for (i, t) in termes.iter().enumerate() {
        let veut = trier(&vu[i * pas]);
        trouves += usize::from(i % 3 == 0 && veut != [""]);
        for k in 0..INDEX.len() {
            assert_eq!(trier(&vu[i * pas + 1 + k]), veut, "terme {t:?}, index {}\n{}", INDEX[k].0, sqls[i * pas + 1 + k]);
            servis[k] += usize::from(sqls[i * pas + 1 + k].contains("MATCH"));
        }
    }
    // L'essai doit exercer l'index, et des termes qui trouvent quelque chose.
    assert!(servis.iter().all(|s| *s > 60) && trouves > 100, "index consulté {servis:?} fois, {trouves} termes trouvés");
}

#[test]
fn l_index_n_est_consulte_que_quand_il_couvre_le_terme() {
    let conds = |q: &str, s: &Schema| compile(q, s).expect(q).sql.split(" WHERE ").skip(1).collect::<Vec<_>>().join(" WHERE ");
    let pre = |table: &str, m: &str, like: &str| {
        format!("(\"id\" IN (SELECT rowid FROM \"{table}\" WHERE \"{table}\" MATCH '\"message\" : ({m})') AND message LIKE '%{like}%')")
    };
    let (defaut, mots, tri) = (avec_index(0), avec_index(1), avec_index(2));
    assert_eq!(conds("search \"login failed\"", &defaut), pre("fts_defaut", "\"failed\" *", "login failed"));
    assert_eq!(conds("search \"a login failed.\"", &defaut), pre("fts_defaut", "\"login failed\"", "a login failed."));
    assert_eq!(conds("search 10.0.0.5", &defaut), pre("fts_defaut", "\"0 0 5\" *", "10.0.0.5"));
    assert_eq!(conds("search \"/etc/x y_z\"", &defaut), pre("fts_defaut", "\"etc x y\" *", "/etc/x y_z"));
    assert_eq!(conds("search \"it's ok\"", &tri), pre("fts_tri", "\"it''s ok\"", "it''s ok"));
    assert_eq!(conds("search error", &tri), pre("fts_tri", "\"error\"", "error"));
    assert_eq!(conds("search \"50% cpu\"", &tri), pre("fts_tri", "\" cpu\"", "50% cpu"));
    for (s, q) in [(&defaut, "search error"), (&mots, "search 10.0.0.5"), (&tri, "search ok"), (&tri, "search \"a_b\""), (&defaut, "search \"é ok\"")] {
        if q.contains('é') {
            assert!(conds(q, s).contains("\"ok\" *"), "{}", conds(q, s)); // l'espace suffit à séparer
        } else {
            assert_eq!(conds(q, s), conds(q, &Schema::events()), "`{q}`");
        }
    }
    // Un filtre de champ n'est pas un terme libre ; un masque sur la colonne refuse toujours.
    assert_eq!(conds("search message=\"login failed\"", &tri), conds("search message=\"login failed\"", &Schema::events()));
    let mut m = FieldMaskSet::new();
    m.insert("message", MaskAction::Mask);
    refus(&avec_index(2).with_masks(m), &[("search \"login failed\"", "recherche plein-texte interdite")]);
    // Les autres dialectes ignorent l'index.
    let duck = |s: Schema| compile("search \"login failed\"", &s.with_dialect(&guatx_core::soql::DUCKDB_DIALECT)).expect("duckdb").sql;
    assert_eq!(duck(avec_index(2)), duck(Schema::events()));
}
