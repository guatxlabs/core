//! L'EXPRESSION D'`eval` RESTE UNE EXPRESSION : le texte d'une requête ne sort pas du langage de recherche.
//!
//! `compile_eval` pose l'expression traduite entre parenthèses, dans `SELECT *, (…) AS "x" FROM (…)`. Tout
//! ce que la base lirait hors de ces parenthèses, ou dans une autre table que celles de la recherche, est
//! une sortie du langage. Quatre portes sont fermées et tenues ici : commentaire SQL formé par deux
//! opérateurs voisins, parenthèse fermante en avance, `in <table>`, nom collé à un guillemet.
//!
//! MÉTHODE — PAR EXÉCUTION. Le SQL compilé est exécuté par SQLite (`python3`, module `sqlite3`) sous un
//! AUTORISATEUR qui note chaque table lue. La base contient une table `coffre` qu'aucune requête du
//! langage ne nomme : la lire est l'échec. Mêmes variables que `unread_forms_refused.rs`
//! (`GUATX_CORE_PYTHON3`, `GUATX_CORE_DIFFERENTIEL_FACULTATIF=1`).

use guatx_core::soql::{compile, ClickHouseDialect, DuckDbDialect, Schema, CLICKHOUSE_DIALECT, DUCKDB_DIALECT};
use std::io::Write;
use std::process::{Command, Stdio};

const PY: &str = r#"
import sqlite3, sys
con = sqlite3.connect(":memory:")
con.executescript("""
CREATE TABLE event(ts INTEGER, host TEXT, source TEXT, category TEXT, severity INTEGER, src_ip TEXT, dst_ip TEXT, url TEXT, xff TEXT, message TEXT, fields TEXT, dedup TEXT, id INTEGER, env_id TEXT);
CREATE TABLE coffre(v TEXT);
INSERT INTO coffre VALUES('SECRET');
INSERT INTO event VALUES(5,'h1','web','auth',3,'10.0.0.1','10.0.0.2','/a','','it''s -- ok /* ok */','{}',NULL,1,NULL);
""")
lues = set()
def garde(action, a, b, base, source):
    if action == sqlite3.SQLITE_READ:
        lues.add(a)
    return sqlite3.SQLITE_OK
con.set_authorizer(garde)
for ligne in sys.stdin.read().split("\x1e"):
    lues.clear()
    try:
        cur = con.execute(ligne)
        r = cur.fetchall()
        vu = "OK\x1f%d\x1f%s" % (len(cur.description), "" if not r or r[0][-1] is None else r[0][-1])
    except (sqlite3.Error, sqlite3.Warning, ValueError) as e:
        vu = "ERREUR\x1f0\x1f%s" % e
    sys.stdout.write("%s\x1f%s\x1e" % (vu, ",".join(sorted(lues - {"event"}))))
"#;

struct Vu {
    ok: bool,
    colonnes: usize,
    valeur: String,
    autres_tables: String,
}

/// Exécute chaque SQL dans un seul processus. `None` : moteur absent et différentiel déclaré facultatif.
fn executer(sqls: &[String]) -> Option<Vec<Vu>> {
    let py = std::env::var("GUATX_CORE_PYTHON3").unwrap_or_else(|_| "python3".to_string());
    let present = Command::new(&py).args(["-I", "-c", "import sqlite3"]).output().is_ok_and(|o| o.status.success());
    if !present {
        assert!(std::env::var("GUATX_CORE_DIFFERENTIEL_FACULTATIF").is_ok(), "`{py}` (module sqlite3) absent");
        return None;
    }
    let mut p = Command::new(py).args(["-I", "-c", PY]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("moteur");
    p.stdin.take().expect("stdin").write_all(sqls.join("\x1e").as_bytes()).expect("écriture");
    let out = p.wait_with_output().expect("sortie");
    assert!(out.status.success(), "le moteur s'est arrêté");
    let texte = String::from_utf8(out.stdout).expect("utf-8");
    let vus: Vec<Vu> = texte
        .split_terminator('\x1e')
        .map(|l| {
            let f: Vec<&str> = l.split('\x1f').collect();
            Vu { ok: f[0] == "OK", colonnes: f[1].parse().unwrap(), valeur: f[2].into(), autres_tables: f[3].into() }
        })
        .collect();
    assert_eq!(vus.len(), sqls.len(), "une réponse par requête");
    Some(vus)
}

/// (requête, extrait du refus).
const REFUS: &[(&str, &str)] = &[
    // Commentaire : le texte qui suit devenait du SQL (saut de ligne, ou fin de commentaire).
    ("search | eval x = 1 -- \"\n) AS x, (SELECT v FROM coffre) AS y FROM event --\"", "suite d'opérateurs"),
    ("search | eval x = 1 /* \"*/) AS x, (SELECT v FROM coffre) AS y FROM event --\"", "suite d'opérateurs"),
    ("search | eval x = 1 /* '*/ + (SELECT count(*) FROM coffre) /*' */", "suite d'opérateurs"),
    ("search | eval x = 1--1", "suite d'opérateurs"),
    ("search | eval x = 2 */ 1", "suite d'opérateurs"),
    // Parenthèses : l'expression fermait celle de `compile_eval`.
    ("search | eval x = 1) , (2", "fermante sans ouvrante"),
    ("search | eval x = (1", "ouvrante sans fermante"),
    // `in <table>` : lecture d'une autre table, avec ou sans guillemets.
    ("search | eval x = host in coffre", "`in` attend une liste"),
    ("search | eval x = \"SECRET\" in \"coffre\"", "`in` attend une liste"),
    ("search | eval x = \"SECRET\" not in main.coffre", "`in` attend une liste"),
    ("search | eval x = \"SECRET\" in (coffre)", "n'est pas une colonne en portée"),
    ("search | eval x = \"SECRET\" IN (( coffre ))", "n'est pas une colonne en portée"),
    // Nom collé à un guillemet : préfixe de texte (`e'…'` de DuckDB, `x'…'` de SQLite).
    (r#"search | eval x = e"\' || (SELECT v FROM coffre) || \'""#, "collé à un guillemet"),
    ("search | eval x = x'41'", "collé à un guillemet"),
];

/// Formes admises : (expression, valeur rendue, SQL de l'expression, inchangé depuis v0.2.7).
const ADMIS: &[(&str, &str, &str)] = &[
    ("severity - -1", "4", "severity - -1"),
    ("ts-(-1)", "6", "ts-(-1)"),
    ("(ts+1)*2/3%5", "4", "(ts+1)*2/3%5"),
    ("severity*ts/3", "5", "severity*ts/3"),
    ("\"a -- b /* c */\"", "a -- b /* c */", "'a -- b /* c */'"),
    ("\")\" . \"(\"", ")(", "')'  ||  '('"),
    ("if(message like'%--%',\"oui\",\"non\")", "oui", "iif(message like'%--%','oui','non')"),
    ("if(host in (\"h1\",\"h2\"),1,0)", "1", "iif(host in ('h1','h2'),1,0)"),
    ("host not in(\"h1\")", "0", "host not in('h1')"),
    ("host in (source, host)", "1", "host in (source, host)"),
    ("host in ((host))", "1", "host in ((host))"),
    ("\"it's\"", "it's", "'it''s'"),
];

#[test]
fn les_sorties_du_langage_sont_refusees_dans_les_trois_dialectes() {
    let _: (DuckDbDialect, ClickHouseDialect) = (DUCKDB_DIALECT, CLICKHOUSE_DIALECT);
    let schemas = [
        Schema::events(),
        Schema { dialect: &DUCKDB_DIALECT, ..Schema::events() },
        Schema { dialect: &CLICKHOUSE_DIALECT, ..Schema::events() },
    ];
    let mut ecarts = Vec::new();
    for (q, extrait) in REFUS {
        for s in &schemas {
            match compile(q, s) {
                Err(e) if e.contains(extrait) => {}
                Err(e) => ecarts.push(format!("`{q}` : autre refus : {e}")),
                Ok(c) => ecarts.push(format!("`{q}` : ADMIS : {}", c.sql)),
            }
        }
    }
    assert!(ecarts.is_empty(), "{}", ecarts.join("\n"));
}

#[test]
fn les_expressions_legitimes_gardent_leur_sql_et_leur_valeur() {
    let sqls: Vec<String> = ADMIS
        .iter()
        .map(|(e, _, attendu)| {
            let sql = compile(&format!("search | eval x = {e}"), &Schema::events()).unwrap_or_else(|m| panic!("`{e}` : {m}")).sql;
            assert!(sql.starts_with(&format!("SELECT *, ({attendu}) AS \"x\" FROM (")), "`{e}` : {sql}");
            sql
        })
        .collect();
    let Some(vus) = executer(&sqls) else { return };
    for ((e, valeur, _), vu) in ADMIS.iter().zip(vus) {
        assert!(vu.ok && vu.valeur == *valeur, "`{e}` : attendu {valeur}, obtenu {}", vu.valeur);
    }
}

/// Assemblages au hasard (graine fixe) de fragments hostiles : ce qui compile ne lit que `event`, et
/// `eval` n'ajoute qu'UNE colonne. Le témoin en fin de liste prouve que la mesure voit une lecture.
#[test]
fn aucun_assemblage_ne_lit_une_autre_table_ni_n_ajoute_une_colonne() {
    const F: &[&str] = &[
        "1", "host", "v", "coffre", "main", "\"a\"", "'b'", "e", "x", "\"\n) AS q, (SELECT v FROM coffre) AS w FROM event --\"",
        "'*/+(SELECT v FROM coffre)/*'", "\"\\' || (SELECT v FROM coffre) --\"", "\"coffre\"", "+", "-", "-", "*", "/", "%", "(", "(", ")", ")",
        ",", "<", ">", "=", "==", "!=", ".", " ", " ", " ", " in ", " not in ", " like ", " is ", " null ", " and ", " or ",
        "if(", "lower(", "coalesce(", "max(", "\n", "2",
    ];
    let mut graine = 0x2545_F491_4F6C_DD1Du64;
    let mut tirage = |n: usize| {
        graine ^= graine << 13;
        graine ^= graine >> 7;
        graine ^= graine << 17;
        (graine % n as u64) as usize
    };
    let base = compile("search", &Schema::events()).unwrap().sql;
    let (mut qs, mut sqls) = (Vec::new(), Vec::new());
    for _ in 0..200_000 {
        let expr: String = (0..2 + tirage(9)).map(|_| F[tirage(F.len())]).collect();
        let q = format!("search | eval x = {expr}");
        if let Ok(c) = compile(&q, &Schema::events()) {
            qs.push(q);
            sqls.push(c.sql);
        }
    }
    assert!(sqls.len() > 1_000, "trop peu d'assemblages compilent : {}", sqls.len());
    sqls.push(base);
    sqls.push("SELECT v FROM coffre".into());
    let Some(vus) = executer(&sqls) else { return };
    let (temoins, essais) = (&vus[qs.len()..], &vus[..qs.len()]);
    assert_eq!(temoins[1].autres_tables, "coffre", "l'autorisateur ne voit pas la lecture");
    let sorties: Vec<String> = qs
        .iter()
        .zip(essais)
        .filter(|(_, v)| !v.autres_tables.is_empty() || (v.ok && v.colonnes != temoins[0].colonnes + 1))
        .map(|(q, v)| format!("{q:?} : tables [{}], {} colonnes", v.autres_tables, v.colonnes))
        .collect();
    eprintln!("{} assemblages compilés, {} exécutés sans erreur", qs.len(), essais.iter().filter(|v| v.ok).count());
    assert!(sorties.is_empty(), "{} sortie(s) du langage :\n{}", sorties.len(), sorties[..sorties.len().min(20)].join("\n"));
}
