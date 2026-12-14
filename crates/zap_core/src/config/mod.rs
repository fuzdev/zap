//! Config evaluation — runs `zap.ts` through a pinned `gro eval` (via
//! the shared `fuz_eval` crate) and parses the value into the `zap_types` schema.
//!
//! The operator-facing builder API, and the tables of ambient inputs a config is
//! refused, are [`DRIVER_JS`], an ES module (`driver.js`, embedded at compile
//! time) written to `gro`'s stdin as its driver. The spawn and the parse live in
//! [`eval`]; which `gro` runs, and the blake3 it must hash to, are [`gro`]'s.

pub mod eval;
pub mod eval_cache;
pub mod gro;

pub use eval::{EvaluatedConfig, eval_config, eval_config_raw};
pub use eval_cache::{EvalCacheMode, EvalCacheObservation, eval_cached, mode_from_env};

/// The embedded eval driver (the builder API and the refused ambient inputs), written
/// to `gro eval`'s stdin.
///
/// Read from `driver.js` beside this module and embedded at compile time; its
/// blake3 is part of the eval cache's key ([`eval_cache`]) and is what `gro`'s
/// envelope must name. It lives under `crates/`, outside the site's `src/`, so the
/// site's JS tooling doesn't format it, and `eslint.config.js` ignores it. Must stay in
/// sync with `zap_types::schema` — it returns the JSON that schema parses.
pub const DRIVER_JS: &str = include_str!("driver.js");

#[cfg(test)]
mod tests {
    use zap_types::schema::ResourceType;

    use super::DRIVER_JS;

    /// Pull the wire values out of the driver's `RESOURCE_TYPES` map (the
    /// `'package'` in `pkg: 'package',`), so a test can compare them to the
    /// schema's `ResourceType`.
    fn driver_resource_kinds() -> Vec<String> {
        let start = DRIVER_JS
            .find("const RESOURCE_TYPES = {")
            .expect("the driver declares RESOURCE_TYPES");
        let block = &DRIVER_JS[start..];
        let end = block.find("};").expect("RESOURCE_TYPES object is closed");
        let mut kinds = Vec::new();
        for line in block[..end].lines() {
            if let Some(idx) = line.find(": '") {
                let rest = &line[idx + 3..];
                if let Some(close) = rest.find('\'') {
                    kinds.push(rest[..close].to_owned());
                }
            }
        }
        kinds
    }

    /// The driver's resource-kind set must equal `ResourceType` exactly. Adding
    /// a kind to one side without the other would drift silently until a real
    /// config hit it; nothing else couples the embedded JS to the schema.
    #[test]
    fn driver_js_kinds_match_resource_type() {
        let driver = driver_resource_kinds();

        // Every driver kind parses to a `ResourceType` (driver ⊆ enum).
        for kind in &driver {
            let parsed: Result<ResourceType, _> = serde_json::from_str(&format!("\"{kind}\""));
            assert!(
                parsed.is_ok(),
                "driver emits unknown resource kind {kind:?}"
            );
        }

        // Every `ResourceType` appears in the driver (enum ⊆ driver)…
        for variant in ResourceType::ALL {
            assert!(
                driver.iter().any(|k| k == variant.as_str()),
                "driver is missing resource kind {:?}",
                variant.as_str(),
            );
        }

        // …and the counts match, so neither side carries an extra kind.
        assert_eq!(
            driver.len(),
            ResourceType::ALL.len(),
            "driver kind count != ResourceType::ALL count",
        );
    }
}
