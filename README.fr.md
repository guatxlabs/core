# guatx-core

[English](README.md) | [Français](README.fr.md)

**Cœur partagé GuatX — neutre, public.** Le ~70 % commun à Plume (SOC bleu, publié sous AGPL-3.0 :
[guatxlabs/plume](https://github.com/guatxlabs/plume)) et à la console Forge (rouge),
extrait pour n'avoir **qu'une seule implémentation** des primitives critiques.

*Rust · lib · trois dépendances directes : `regex`, `serde_json`, `zeroize` — voir
[Dépendances](#dépendances).*

Sous licence LGPL-3.0-or-later, voir [COPYING.LESSER](COPYING.LESSER).

## Pourquoi
- **Source unique de vérité** : un bug corrigé / une feature ajoutée une fois profite aux deux produits.
- **Cohérence sécurité** : les garde-fous (compilation read-only, allowlist anti-injection, masquage de champs) sont
  **critiques** → une seule implémentation auditée vaut mieux que deux qui divergent.

## Contenu
- `soql` — le compilateur **GXQL** (*GuatX Query Language* ; **anciennement appelé « SOQL »** — même
  langage, même syntaxe, seul le nom change : `SOQL` était le nom du langage de requête de Salesforce).
  Le **module Rust reste `soql`** : le renommage porte sur le **nom du langage**, pas sur l'API — les
  identifiants publics (`guatx_core::soql::*`, `soql_esc`, `GUATX_SOQL_MAX_*`) sont **inchangés**, la
  lib a été taguée v0.2.2 au renommage et reste consommée telle quelle par Plume et Forge.
  **La frontière du renommage, pour qu'elle ne soit pas prise pour un oubli :** ce qu'un UTILISATEUR
  lit dit `GXQL` (interfaces, documentation, messages d'erreur rendus) ; ce qu'un CONTRIBUTEUR lit
  garde `soql` (nom de module, identifiants, et les commentaires de `src/soql/` qui les décrivent).
  Renommer la prose d'un module qui s'appelle `soql`, à côté de fonctions `soql_*`, aurait rendu le
  code MOINS lisible, pas plus. Le critère est donc l'API, pas le fichier.
  Le compilateur **type-SPL complet de Plume**, promu ici et rendu **schéma-générique**
  (`Schema::events()` pour Plume · `Schema::forge()` pour Forge). Une base (`search` / `metric` /
  `<alt>`) puis **18 étapes de pipeline**, sous **20 noms** (`head`/`limit` et `top`/`rare` sont deux
  paires d'alias) : `stats` · `timechart` · `where` · `sort` · `head`/`limit` · `rex` · `fields` ·
  `table` · `rename` · `dedup` · `top`/`rare` · `eventstats` · `rate` · `eval` · `mvexpand` ·
  `lookup` · `append`[..] · `join` f[..]. Ces deux chiffres sont ceux du **dispatcheur**, et un test
  les y compare (`the_readme_step_count_is_the_one_the_dispatcher_gives`) — la liste ci-dessus ne
  peut donc plus cesser de suivre le code, ce qui est exactement ce qui était arrivé au « 16 » qu'elle
  annonçait. SQL **read-only**, valeurs **échappées+inlinées**
  (`soql_esc`, quotes doublées), idents validés, mots-clés SQL interdits dans `eval`, récursion ≤3.
  Les UDF `regexp`/`re_cap` (pour `=~`/`rex`) sont enregistrées par le consommateur sur sa connexion.
- `attack` — correspondance technique → tactique MITRE ATT&CK (Enterprise), une table tenue à la main.
- `cim` — le contrat CIM : taxonomie `category`, champs cœur, vocabulaire `action`, version du contrat.
- `ti` — objets STIX 2.1 `indicator` → indicateurs de compromission. Un motif qui ne se traduit pas
  fidèlement est écarté avec sa raison.
- `store` — types de données simples du store (lignes à insérer, lignes lues), sans pilote de base.
- `secret` — `SecretValue` (caviardé en `Debug`, mis à zéro à la libération) et les fournisseurs `file:`,
  `env:` et `literal:` ; le fournisseur `vault:` est apporté par le consommateur.
- `ai` — langage naturel → GXQL : le contrat de fournisseur et des fonctions pures, sans réseau. Le modèle
  propose, le compilateur décide, rien n'est exécuté.

| Feature (toutes éteintes par défaut) | Ce qu'elle ajoute |
|---|---|
| `forge` | le schéma Forge, `Schema::forge()` |
| `cold_tier` | la variante `StoreHandle::Parquet`, sans dépendance `parquet` ici |
| `ai` | le module `ai` |

L'authentification, l'exécution des requêtes et le stockage ne sont **pas** dans cette crate : ils vivent
dans Plume et Forge. Y remonter les deux premiers (argon2, host-guard anti-rebinding, exécution
read-only) reste un projet.

## Règle d'or
**Rien d'offensif ici.** Modules d'attaque, évasion WAF/CF, logique ROE → restent dans **Forge**, dépôt
séparé qui dépend de ce cœur. `guatx-core` ne contient que de l'infra générique (requête,
vocabulaires partagés, types de données, secrets).

## Usage
```toml
[dependencies]
guatx-core = { git = "https://github.com/guatxlabs/core", tag = "v0.2.7" }
```
```rust
use guatx_core::soql::{compile, Schema};
let c = compile("search severity=HIGH | stats count by mitre | sort -count", &Schema::events())?;
// c.sql = SQL read-only prêt à exécuter ; c.columns = colonnes de sortie.
// NB : le compilateur ÉCHAPPE et INLINE les valeurs (pas de paramètres liés) — l'échappement est
// délégué au `Dialect` de la cible (SQLite/DuckDB/ClickHouse), c'est le point d'étranglement unique.
```
```sh
cargo test                   # 208 tests (166 unitaires + 36 d'intégration + 5 parité différentielle + 1 doctest), 2 ignorés
cargo test --features forge  # 230 tests (schéma + tests Forge activés)
cargo test --all-features    # 239 tests (+ modules `ai` et `cold_tier`)
```

### Nom de champ et recherche plein-texte
Un nom de champ n'accepte que **lettres, chiffres et `_`** (et `-` si le schéma le demande, cf.
[Lectures optionnelles](#lectures-optionnelles-éteintes-par-défaut)).

**Ce qui est refusé.** Dans un filtre de base (`search …`) ou un `where`, un terme dont la **partie
gauche** a la *forme* d'un nom de champ sans en être un valide est **refusé**, avec un message qui
nomme cette partie gauche. Sont concernées les deux syntaxes de filtre :

| Syntaxe | Ce qui décide du nom | Refusé |
|---|---|---|
| jeton `nom<op>valeur` (`=` `:` `!=` `>=` `<=` `>` `<` `=~`), collé ou espacé | la partie gauche de l'opérateur, blancs délimiteurs retirés | `x-forwarded-for=1.2.3.4` · `http.status>=500` · `foo-bar = 1` · `x-forwarded-for="10.0.0.1"` (guillemeter la *valeur* n'exempte pas) |
| clause `nom [not] in (…)` | tout ce qui précède `in` jusqu'à la frontière du jeton (le **blanc**, la seule de ce langage), **moins** les parenthèses ouvrantes de tête, qui sont du groupement — **pas** une classe de caractères | `src-ip in (10,11)` · `cache/status in (200,302)` · `user@host in (1,2)` · `-foo in (1,2)` · `foo(host in (1,2)` · `count(src_ip in (10,11))` |

Le laisser filer donnerait un scan plein-texte non borné — ou, pour `in (…)`, un filtre sur un *autre*
champ que celui écrit (le suffixe après le séparateur) : dans les deux cas un jeu de lignes différent
de celui demandé, sans un mot. La garde vaut aux mêmes conditions dans une sous-recherche
(`append […]`, `join f […]`), à toute profondeur.

**Ce qui n'est PAS refusé.** Une parenthèse ouvrante **de tête** est du **groupement**, pas une partie
du nom : elle est retirée de la tête du jeton, remise dans le texte du filtre, et le reste doit être un
identifiant entier. Mesuré : `search (dport in (80,443))` et `search ((foo in (1,2)))` rendent le SQL
de v0.2.0 à l'octet près, tandis que `search foo(host in (1,2)` est refusé. Le peeling n'a lieu qu'**en
tête** : `search (a) in (1,2)` réclame `a)` et est refusé.

Une **phrase quotée** reste une recherche plein-texte, inchangée :
`search "user-agent=curl/7.68"`, `search "x-forwarded-for in (1,2)"`, `search "foo-bar"=1`. La
quotation compte pour ce qu'elle couvre à **gauche de l'opérateur**, pas pour le fait qu'il y ait un
guillemet quelque part : `search source="web"` reste le filtre indexé `"source" = 'web'`, et
`search x-forwarded-for="10.0.0.1"` est refusé. Une quotation **non close** n'exempte rien.

**L'échappatoire.** Dans un **filtre de base**, le message d'erreur suggère votre propre texte entre
guillemets — c'est une tranche du texte que vous avez tapé, espaces et ponctuation compris. Mesuré :
`search foo-bar = 1` suggère `"foo-bar = 1"`, et `search "foo-bar = 1"` compile en
`message LIKE '%foo-bar = 1%'`. Les guillemets étant des **délimiteurs** (le tokenizer ne les conserve
jamais), le texte suggéré est le vôtre *sans ses guillemets internes* : `search foo-bar=a"b"` suggère
`"foo-bar=ab"`. L'étape `where` refuse elle aussi un nom invalide, mais avec son libellé propre et
**sans** suggestion (`where : champ invalide : foo-bar` — mesuré) : `where` n'a pas de recherche
plein-texte vers laquelle se rabattre.

**Limite mesurée, non fermée :** cette garde n'existe pas dans `eval`, et ne peut pas y exister — dans
une expression, `-` est l'opérateur de soustraction. `search | eval x = foo-bar` émet `(foo-bar)` et
`eval x = foo - bar` émet `(foo - bar)` : **ces deux SQL ne sont pas identiques à l'octet** — ils ne
diffèrent que par des blancs (mesuré par le test ci-dessous), et SQLite les compile en le **même
programme** (mesuré : `EXPLAIN SELECT (foo-bar) FROM t` et `EXPLAIN SELECT (foo - bar) FROM t` rendent
un bytecode identique, sqlite 3.53.3). Rien dans l'entrée ne sépare donc les deux lectures ; un nom mal
écrit y échoue à l'**exécution** (colonne inexistante) et non à la compilation ; même là, un `'` isolé
est rejeté (`eval : chaîne non terminée`), pas inliné brut.

**Aucun nom écrit ne ressort brut dans le SQL — propriété dérivée, non énumérée.** Un nom de champ qui
atteint le SQL doit être soit **refusé** (un identifiant valide ne contient pas de guillemet simple),
soit ressortir **échappé** (une valeur légitime a son `'` doublé). Le test
`no_user_written_name_reaches_the_sql_raw_whatever_the_step` engendre depuis le dispatcheur — sans
nommer d'étape — un jeton portant un `'` dans chaque position d'argument de chaque étape, sur les 4
schémas, et vérifie que sa **forme brute** n'apparaît jamais dans le SQL émis : sinon un nom aurait fui
sans validation (`json_extract(fields,'$.a'b')`, littéral cassé) ou une valeur serait sortie non
échappée. C'est ce qui remplace l'ancienne énumération à la main (qui prétendait lister « les autres
étapes » et oubliait `rex` et `join`, tous deux mesurés comme validant) — `eval` reste la seule
exception documentée ci-dessus, et elle refuse quand même le `'` non terminé.

**Une liste de champs séparée par des virgules est décidée à un seul endroit** (`FieldList`) : `stats
by`, `timechart by`, `eventstats by`, `metric by`, `fields`, `dedup`, `table` et `lookup … OUTPUT`.
Aucune entrée n'y est jetée, donc une liste demandée ne peut pas s'évaporer en silence ni émettre du
SQL invalide. Mesuré, refusé partout où le séparateur est la **virgule seule** : `by`, `by ,`,
`by ,src_ip`, `by src_ip,`, `by src_ip,,host`, `fields`, `fields ,`, `fields ,src_ip`, `dedup ,src_ip`.

**Un nom dans `by` doit être en portée** (`field_in_scope`, même porte pour `stats by`, `timechart by`,
`eventstats by`). Le critère est dérivé de la résolution de champ : une colonne vivante (colonne réelle
de la base, label déclaré par `metric … by <label>`, alias produit par une étape amont), un alias de
knowledge object dont la source est vivante, ou une clé du sac JSON tant que le sac (`fields`) est encore
en portée — les clés sont dynamiques, une clé absente groupe sous NULL. Tout autre nom est refusé en le
nommant et en listant la portée. Ce que ce refus ferme, mesuré : `metric x | stats max(value) by date`
compilait en `GROUP BY "date"` ; faute de colonne, SQLite lit `"date"` comme la chaîne littérale, toutes
les lignes tombent sous un seul libellé et la requête rend UNE ligne dont la première colonne vaut
« date » — un total déguisé en groupe. Même mécanique après un repli du sac :
`… | stats count by src_ip | stats sum(count) by dport`. Le message oriente vers `timechart span=<durée>` quand le nom est un mot de
calendrier (`date`, `hour`, …) : la tranche de temps existe dans le langage, c'est `timechart span=`,
pas `by hour`. Limite connue : sur une base à sac JSON, `by date` reste une clé JSON plausible
(`fields.date`) — indécidable à la compilation, la sortie montre alors une clé NULL, jamais le libellé.

**Sous un masque de champ, le sac JSON n'est jamais lu brut** (`bag_may_carry_masked_value`, une seule
décision pour tout le compilateur). Le sac (`fields`) est écrit tel que le producteur de l'événement le
fournit : il peut porter une clé de n'importe quel nom, y compris celui d'une colonne réelle. Dès que le
jeu de masques de l'appelant n'est pas vide, toute lecture du sac retire donc chaque nom masqué — en
sortie, dans une expression, comme clé de groupe, de partition ou de tri, et pour un alias qui n'en diffère
que par la casse — et ce qui ne peut pas lire un sac caviardé est refusé en le disant : un prédicat de base
sur le sac (`search fields=…`, joker, expression régulière, `in`) et une jointure dont la clé est le sac.
Coût assumé : un appelant masqué filtre par nom de clé (`search <clé>=…`), plus sur le texte du sac ; cela
vaut pour tout appelant quand une règle de déni s'applique à tous les rôles. Sans aucun masque, le SQL
émis est inchangé à l'octet.

**Ce que le compilateur ne lit pas est refusé, jamais jeté ni lu de travers.** Trois familles de formes
rendaient un résultat faux sans erreur ; elles sont refusées en disant quoi écrire, et aucune grammaire
n'est ajoutée. *Le découpage en étapes respecte les guillemets doubles* : une barre verticale ou un crochet
dans une valeur entre guillemets (`search url=~"/a|/b" | stats count`) n'est plus une frontière ; un
guillemet non fermé est refusé. Dans une étape `rex`, et elle seule, `\"` est un guillemet du motif.
*`search` relie ses termes par ET* : un `OR`, un `AND` ou un `NOT` nu et une parenthèse de groupement
sont refusés (alternative : `champ in (a, b)` ou `champ=~"a|b"` ; négation : `champ!=valeur` ou
`champ not in (…)` ; le mot ou la parenthèse comme texte : entre guillemets). *Une étape lit une grammaire
fixe* : un second agrégat ou un alias dans `stats`, `eventstats` et `timechart` (`stats count as n` →
`| rename count AS n`), un `BY` en majuscules, un argument en trop de `sort`, `head`, `top`, `rare`,
`mvexpand`, `lookup`, `rate`, `append` ou `join` sont refusés en nommant le jeton. Coût assumé : un
guillemet double isolé ne s'écrit plus hors d'un motif `rex` entre guillemets (dans une expression
régulière : `\x22`). `where` lit une comparaison : un `or`/`and` suivi d'une seconde est refusé aussi,
comme un nombre négatif dans `top`/`rare`. Sans aucune de ces formes, le SQL émis est inchangé à l'octet.

**Ce n'est pas une liste d'étapes, c'est une propriété vérifiée sur celles que le code déclare.** Une
énumération écrite à la main avait déjà manqué une étape : `lookup … OUTPUT` découpait la chaîne
elle-même, si bien que `lookup t k OUTPUT` et `lookup t k OUTPUT ,` compilaient en retombant sur la
branche « OUTPUT absent » — la projection demandée disparaissait sans un mot. Deux tests remplacent
l'énumération, et ils ne nomment aucune étape :
- `no_typed_field_list_can_evaporate_whatever_the_step` **lit le dispatcheur** et le compilateur de
  chaque étape, en dérive les positions de liste (*une position est une liste de noms si changer les
  noms change le SQL*) et vérifie sur chacune, sur les 4 schémas livrés, qu'une liste sans aucun nom
  est refusée. Deux modes, de portée différente et c'est écrit : quand la liste est **tout
  l'argument** (`fields X`, `table X`), la détection est purement comportementale, indépendante de la
  façon dont l'étape découpe ; quand un **mot-clé** l'introduit (`by`, `OUTPUT`), ce mot-clé est lu
  dans le compilateur de l'étape — les mots-clés des étapes livrées le sont, une étape *future* qui
  introduirait une liste par un mot-clé que ce test ne détecte pas y échapperait. Cette limite reste
  une affaire de *projection perdue*, jamais de sécurité : l'invariant « aucun nom non valide n'atteint
  le SQL » est tenu à part et **universellement**, pour toute étape présente ou future, par
  `no_user_written_name_reaches_the_sql_raw` (il plante un nom porteur d'un guillemet dans chaque
  position d'argument de chaque étape et vérifie qu'il n'atteint jamais le SQL émis) ;
- `every_comma_split_of_the_compiler_is_the_door_or_a_written_exception` **lit la source** : tout
  découpage sur la virgule est soit la porte, soit une exception déclarée avec sa raison (valeurs de
  `in`, paires de `rename`, arguments de macro). Le détecteur clé sur le **séparateur virgule** (une
  ligne portant `split` — toute la famille, `split`/`splitn`/`split_once`/`split_terminator`/
  `split_inclusive`/`rsplit` — **et** un littéral virgule `','` ou `","`), donc un nouveau découpage à
  la main le fait échouer quelle que soit la méthode. **Hors de portée, et c'est écrit dans le test :**
  une virgule cachée derrière une constante nommée ou un cast numérique, ou un split étalé sur
  plusieurs lignes — obfuscations qu'on n'écrit pas par accident. La **garantie** pour les étapes du
  dispatcheur reste la garde d'EFFET ci-dessus, qui constate le résultat quelle que soit l'écriture ;
  celle-ci est un garde-fou de forme.

`table` et `lookup … OUTPUT` ont une grammaire différente — le **blanc** y est aussi un séparateur
(`table a b` et `OUTPUT a b` sont légitimes, mesuré) — donc une *suite* de séparateurs y est
indiscernable d'un seul et se réduit : `table a,,b` rend `a` et `b` (limite assumée, mesurée). Ce qui
reste fermé : `table ,` et `lookup t k OUTPUT ,` sont refusés au lieu de disparaître. `table *` et
`table` nu restent des **passe-plat délibérés** (ils ne restreignent pas la projection), inchangés,
comme `lookup` **sans** `OUTPUT` (rien n'a été demandé) — la différence tient à ce que l'utilisateur a
écrit : le mot-clé `OUTPUT` **tapé** est une demande explicite, l'absence de mot-clé n'en est pas une.

**La liste de *valeurs* d'un `champ in (…)` est la porte voisine, et sa frontière est ici.** Ce n'est
pas une liste de noms, et les deux ne peuvent pas décider pareil parce que leurs **domaines** diffèrent :
la chaîne vide n'est pas un nom de champ (refus), mais c'est une **valeur** légitime (un événement peut
porter `host=''`). Ce qui est donc testé est le **texte écrit**, avant retrait des guillemets :
`in ("",b)` rend `IN ('','b')` — la chaîne vide **demandée** survit (elle disparaissait avant, mesuré :
`IN ('b')`) ; une entrée sans aucun texte est une **suite de séparateurs**, indiscernable d'un seul
comme dans `table`, donc `in (a,,b)` rend `IN ('a','b')` (limite assumée, mesurée) ; et la liste
**entièrement** vide (`in ()`, `in (,,)`) ne rend aucune valeur — SQLite n'ayant pas de `IN ()`, elle
se replie sur `1=0` (`in`) / `1=1` (`not in`), jamais sur un filtre évanoui.

### Lectures optionnelles (éteintes par défaut)
Trois lectures se posent sur le `Schema`. Éteintes, chaque requête rend le même SQL, ou le même refus, que
sans elles. Elles le sont parce qu'un consommateur qui lit lui-même le texte de la requête doit d'abord s'y
préparer.

| Méthode | Ce qu'elle lit |
|---|---|
| `with_boolean_filters(true)` | `OR`, `AND`, `NOT` et les parenthèses dans `search` ; `or`/`and`/`not` dans `where` |
| `with_hyphenated_fields(true)` | `user-agent=curl` : un nom de champ à tirets, dans toute étape qui prend un champ |
| `with_fulltext_index(…)` | les termes libres passent d'abord par un index SQLite FTS5, à lignes identiques |

- **Logique booléenne.** `search (host=a OR host=b) NOT user=root`. ET et OU au même niveau demandent des
  parenthèses : `a b OR c` est refusé, car les langages ne lui donnent pas tous le même sens. `NOT` rend
  toute ligne que son terme ne retient pas, y compris sans le champ (`user!=root` les écarte). Dans `search`
  les opérateurs sont en majuscules, et un `or` en minuscules devant une clause est refusé. Dans `where`, un
  mot que ne suit aucune comparaison reste dans la valeur (`where host=a or b` compare à `a or b`).
  **Avant de l'activer**, vérifier tout raccourci qui extrait `source=…` du texte : avec
  `source=a OR source=b`, ne garder que `a` perd des lignes.
- **Champs à tirets.** Dans `eval`, `a-b` reste une soustraction : passer par `rename user-agent AS ua`. Une
  phrase guillemetée reste du texte. Tables de lookup, macros et objets de savoir gardent des identifiants.
- **Index plein texte.** L'index réduit les lignes et le `LIKE` d'origine tranche. Un index de mots
  (`unicode61`) n'aide qu'un terme qui contient un séparateur (`10.0.0.5`, `"login failed"`) ; un mot seul
  demande un index `trigram`. Le consommateur garantit que l'index est à jour. Ce n'est pas toujours plus
  rapide : sur un million de lignes, une adresse rare passe de 158 à 3 ms, mais un terme présent une ligne sur
  deux passe de 1 à 235 ms sur 1 % de la période. À activer requête par requête, pas pour toutes.

### Bornes de compilation (le texte de requête est une entrée NON FIABLE)
La compilation a lieu **avant** tout budget d'exécution du store : elle porte donc ses propres bornes.
Chacune a un défaut sûr et se règle par l'environnement. **Au dépassement, une erreur claire est rendue
à l'appelant** — jamais un panic, jamais une valeur substituée en silence.

| Variable | Défaut | Plafond | Ce qu'elle borne |
|---|---|---|---|
| `GUATX_SOQL_MAX_SPAN_SECS` | `315360000` (10 ans) | `315360000` | le bucket `timechart span=` (secondes) |
| `GUATX_SOQL_MAX_STAGES` | `64` | `1024` | le nombre d'étapes de pipe d'un pipeline |
| `GUATX_SOQL_MAX_SQL_BYTES` | `1048576` (1 Mio) | `16777216` | la taille du SQL émis, vérifiée après chaque étape |
| `GUATX_SOQL_MAX_TEXT_BYTES` | `1048576` (1 Mio) | `16777216` | la taille du texte de requête accepté |

Une borne de sécurité peut être **baissée, pas retirée** : au-dessus du plafond la valeur est refusée
(la borne du span, dont le plafond vaut le défaut, ne peut donc qu'être baissée).

Portée exacte de la borne de SQL : elle est vérifiée **après** chaque étape émettrice (la base, chaque
champ calculé, chaque lookup automatique, puis chaque étape de pipe). Le pic **transitoire** d'une
étape n'est donc pas borné par elle : c'est la borne du **texte d'entrée** qui le contient. Ordre de
grandeur mesuré du couple : 400 006 octets de texte produisent 4 600 089 octets de SQL (×11,5) — donc
refus, la borne de SQL étant franchie dès la première étape.

Une variable **présente mais illisible** (non numérique, ≤ 0, au-dessus du plafond) est signalée comme
une erreur de configuration, et non ramenée en silence au défaut : une borne que l'opérateur croit avoir
posée ne doit jamais être ignorée sans le dire. Conséquence assumée, à connaître avant de déployer :
tant que la variable est illisible, **toute requête qui consulte cette borne échoue** (fail-closed), et
le message le dit — c'est une erreur de configuration *serveur*, pas une erreur de la requête. Seule une
valeur **valide** est mise en cache (lecture unique par processus) : corriger une variable illisible ne
demande **pas** de redémarrer le service ; en revanche une valeur valide déjà lue reste figée jusqu'au
redémarrage.

## Dépendances
Trois crates directes, dix dans tout l'arbre normal (mesuré le 2027-01-01). Aucune ne compile de code C.

| Crate | Pourquoi elle reste |
|---|---|
| `regex` | Le compilateur s'en sert pour lire les clauses `in (…)`, `where` et les groupes de `rex`. Son temps de recherche est linéaire en la taille de l'entrée, ce qui compte sur un texte de requête non fiable. |
| `serde_json` | Fait partie de l'API publique (`store::Rows`) et lit le JSON des fichiers STIX, entrée non fiable. |
| `zeroize` | Efface les secrets de la mémoire. Un effacement écrit à la main peut être supprimé par l'optimiseur sans avertissement. |

`cargo audit` tourne à chaque push et chaque lundi. La procédure de mise à jour est dans
[CONTRIBUTING.fr.md](CONTRIBUTING.fr.md#dépendances).

## Statut
- ✅ Compilateur de Plume **promu + généralisé** ici (18 étapes de pipeline, schéma-générique). Suite complète : 208 tests (230 avec `--features forge`, 239 avec `--all-features`), mesurés le 2027-01-01.
- ✅ Consommé par la console Forge et par Plume via une **git-dep épinglée par tag** :
  `guatx-core = { git = "https://github.com/guatxlabs/core", tag = "v0.2.7" }` — un clone autonome de
  l'un ou l'autre produit compile sans avoir ce dépôt en voisin. **Épinglez `v0.2.7` ou plus récent.**
  Quatre raisons, de gravité très différente :
  - `v0.2.0` émettait, sur une entrée non fiable, des filtres portant sur une colonne que l'utilisateur
    n'avait jamais nommée (faux négatif silencieux dans une règle de détection) — corrigé en `v0.2.1`,
    cf. les notes de ce tag. C'est la raison **de correction** : n'épinglez pas `v0.2.0`.
  - `v0.2.1` est ANTÉRIEUR au renommage du langage en GXQL. Son code est identique à celui de
    `v0.2.2` à trois messages d'erreur près, mais son README parle encore de « SOQL » : un lecteur
    qui suit l'épinglage y atterrit et lit l'ancien nom. C'est la raison **documentaire** — pas un
    défaut, juste un tag qui ne raconte plus le produit.
  - avant `v0.2.6`, certaines formes de requête étaient jetées ou lues de travers en silence
    (un jeton qu'aucune étape ne lit, un `OR` nu, une clé de `stats … by` inconnue), et avant `v0.2.5`
    un prédicat pouvait lire le sac JSON brut sous un masque de champ. `v0.2.6` refuse ce qu'il ne lit
    pas ; cf. les notes des tags `v0.2.4` à `v0.2.6`. C'est la seconde raison **de correction**.
  - avant `v0.2.7`, une expression `eval` pouvait sortir des parenthèses posées autour d'elle ou lire une
    autre table que celle de la recherche, et `where … or`, un `top`/`rare` négatif et `eventstats dc`
    rendaient un résultat faux ou échouaient à l'exécution. C'est la raison **de sécurité**, et la raison
    pour laquelle Plume et Forge sont tous deux en `v0.2.7`.
- ✅ **Adoption par Plume terminée** : harnais de parité différentielle sur le corpus des requêtes
  livrées avec le produit (banc `tests/plume_parity.rs`, 0 divergence inattendue), bascule du daemon, puis suppression
  du compilateur interne. Aucune fonctionnalité perdue — ce cœur est désormais l'unique implémentation.
