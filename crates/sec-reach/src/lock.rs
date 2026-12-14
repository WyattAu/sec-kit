//! The lockfile view: the build as locked and configured.

use crate::advisory::Version;
use alloc::string::String;
use alloc::vec::Vec;

/// A machine-readable view of the locked build: resolved package versions
/// plus the feature state the build declared.
///
/// Versions make `VersionNotInLock` decidable (is the locked version inside
/// an advisory's affected ranges?). Disabled features are recorded only when
/// explicitly declared: an absent feature is unknown, never disabled, so
/// `FeatureDisabled` is never guessed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockView {
    packages: Vec<(String, Version)>,
    disabled_features: Vec<(String, String)>,
}

impl LockView {
    /// An empty lock view.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the locked version of a package, replacing any earlier one.
    pub fn insert(&mut self, package: &str, version: Version) {
        match self
            .packages
            .binary_search_by(|(name, _)| name.as_str().cmp(package))
        {
            Ok(index) => {
                if let Some(slot) = self.packages.get_mut(index) {
                    *slot = (String::from(package), version);
                }
            }
            Err(index) => self
                .packages
                .insert(index, (String::from(package), version)),
        }
    }

    /// Declare a package feature disabled in this build. Only declared
    /// features can ever produce `FeatureDisabled`.
    pub fn declare_disabled(&mut self, package: &str, feature: &str) {
        let pair = (String::from(package), String::from(feature));
        if let Err(index) = self.disabled_features.binary_search(&pair) {
            self.disabled_features.insert(index, pair);
        }
    }

    /// The locked version of a package, if present.
    #[must_use]
    pub fn version(&self, package: &str) -> Option<&Version> {
        self.packages
            .binary_search_by(|(name, _)| name.as_str().cmp(package))
            .ok()
            .and_then(|index| self.packages.get(index))
            .map(|(_, version)| version)
    }

    /// Whether `(package, feature)` was declared disabled.
    #[must_use]
    pub fn is_disabled(&self, package: &str, feature: &str) -> bool {
        self.disabled_features
            .binary_search_by(|(name, declared)| {
                (name.as_str(), declared.as_str()).cmp(&(package, feature))
            })
            .is_ok()
    }

    /// The locked packages, sorted by name.
    #[must_use]
    pub fn packages(&self) -> &[(String, Version)] {
        &self.packages
    }

    /// The declared disabled features, sorted.
    #[must_use]
    pub fn disabled_features(&self) -> &[(String, String)] {
        &self.disabled_features
    }

    /// Number of locked packages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// True when no package is locked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}
