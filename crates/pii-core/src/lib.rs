pub mod catalog;
pub mod checksum;
pub mod ner;
pub mod scanner;
pub mod stream;
pub mod vault;

pub use catalog::{CatalogError, LocaleCatalog, PiiCatalog, PiiRuleSpec};
pub use ner::{
    merge_matches, normalize_ner_label, ContextualNerRecognizer, EntityRecognizer, NerConfig,
    NerSpan,
};
pub use scanner::{EntityMatch, EntityType, PiiScanner};
pub use stream::StreamingRehydrator;
pub use vault::{
    InMemoryVaultStore, PiiSessionVault, PiiVaultStore, SecurityError, SecurityPolicy, TokenFormat,
    ToolTrustLevel,
};

#[cfg(kani)]
mod formal_kani;
