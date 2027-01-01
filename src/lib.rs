//! Cœur partagé GuatX (Plume ↔ Forge).
//!
//! Décision d'archi : « cœur partagé, produits séparés ». Plume (SOC bleu) et la console Forge (rouge)
//! dépendent de cette crate, et n'ont pas de copie de ce qu'elle porte : le compilateur de requêtes
//! [`soql`] (langage GXQL), la correspondance ATT&CK ([`attack`]), le vocabulaire CIM ([`cim`]), la
//! lecture STIX ([`ti`]), les types de données du store ([`store`]) et la résolution de secrets
//! ([`secret`]).
//!
//! Ni réseau, ni base de données ici : l'authentification, l'exécution des requêtes et le stockage
//! restent dans les produits. Trois dépendances directes, justifiées une à une dans le README.

// SPI IA CONSEIL (advisory) — NL→GXQL. Derrière la feature `ai` (DÉFAUT OFF) : le build par
// défaut est byte-identique (mode-0), rien de la couche IA n'entre. Pur `std`, zéro dép nouvelle ; le
// module ne livre QUE le CONTRAT + helpers purs (les impls réseau/vendeur vivent dans le daemon).
#[cfg(feature = "ai")]
pub mod ai;
pub mod attack;
pub mod cim;
pub mod secret;
pub mod soql;
pub mod store;
pub mod ti;
