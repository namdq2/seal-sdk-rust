//! Configuration management for the Seal SDK
//!
//! This module handles configuration validation, default values,
//! and environment variable loading.

use std::collections::HashMap;
use std::time::Duration;

use validator::Validate;

use crate::{
    error::{SealError, SealResult},
    types::{KeyServerConfig, SealClientConfig},
};

/// Default values for configuration
pub struct Defaults;

impl Defaults {
    /// Default request timeout in milliseconds
    pub const TIMEOUT_MS: u64 = 10_000; // 10 seconds
    
    /// Default maximum retries
    pub const MAX_RETRIES: u8 = 3;
    
    /// Default session TTL in minutes
    pub const SESSION_TTL_MIN: u64 = 60; // 1 hour
    
    /// Default verify key servers setting
    pub const VERIFY_KEY_SERVERS: bool = true;
    
    /// Default key cache TTL in seconds
    pub const KEY_CACHE_TTL_SEC: u64 = 300; // 5 minutes
    
    /// Default connection pool size
    pub const CONNECTION_POOL_SIZE: usize = 10;
    
    /// Minimum timeout value
    pub const MIN_TIMEOUT_MS: u64 = 100;
    
    /// Maximum timeout value
    pub const MAX_TIMEOUT_MS: u64 = 300_000; // 5 minutes
    
    /// Maximum number of key servers
    pub const MAX_KEY_SERVERS: usize = 50;
    
    /// Clock skew tolerance in milliseconds
    pub const CLOCK_SKEW_TOLERANCE_MS: u64 = 10_000; // 10 seconds
}

/// Environment variable names
pub struct EnvVars;

impl EnvVars {
    /// Timeout override
    pub const SEAL_TIMEOUT_MS: &'static str = "SEAL_TIMEOUT_MS";
    
    /// Max retries override
    pub const SEAL_MAX_RETRIES: &'static str = "SEAL_MAX_RETRIES";
    
    /// Verification override
    pub const SEAL_VERIFY_SERVERS: &'static str = "SEAL_VERIFY_SERVERS";
    
    /// Default server URLs (comma-separated)
    pub const SEAL_SERVER_URLS: &'static str = "SEAL_SERVER_URLS";
    
    /// API key for servers
    pub const SEAL_API_KEY: &'static str = "SEAL_API_KEY";
    
    /// Log level
    pub const SEAL_LOG_LEVEL: &'static str = "SEAL_LOG_LEVEL";
    
    /// Enable debug mode
    pub const SEAL_DEBUG: &'static str = "SEAL_DEBUG";
}

/// Configuration builder for creating and validating configurations
pub struct ConfigBuilder {
    server_configs: Vec<KeyServerConfig>,
    verify_key_servers: Option<bool>,
    timeout_ms: Option<u64>,
    max_retries: Option<u8>,
    #[cfg(feature = "sui-integration")]
    _sui_client_placeholder: Option<()>,
    environment_overrides: bool,
}

impl ConfigBuilder {
    /// Create a new configuration builder
    pub fn new() -> Self {
        Self {
            server_configs: Vec::new(),
            verify_key_servers: None,
            timeout_ms: None,
            max_retries: None,
            #[cfg(feature = "sui-integration")]
            _sui_client_placeholder: None,
            environment_overrides: true,
        }
    }
    
    /// Add server configurations
    pub fn with_servers(mut self, servers: Vec<KeyServerConfig>) -> Self {
        self.server_configs = servers;
        self
    }
    
    /// Add a single server configuration
    pub fn add_server(mut self, server: KeyServerConfig) -> Self {
        self.server_configs.push(server);
        self
    }
    
    /// Set verification of key servers
    pub fn with_verification(mut self, verify: bool) -> Self {
        self.verify_key_servers = Some(verify);
        self
    }
    
    /// Set timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_ms = Some(timeout.as_millis() as u64);
        self
    }
    
    /// Set timeout in milliseconds
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }
    
    /// Set maximum retries
    pub fn with_max_retries(mut self, max_retries: u8) -> Self {
        self.max_retries = Some(max_retries);
        self
    }
    
    // Note: Sui client integration will be added when sui-sdk is available
    
    /// Disable environment variable overrides
    pub fn without_env_overrides(mut self) -> Self {
        self.environment_overrides = false;
        self
    }
    
    /// Build and validate the configuration
    pub fn build(self) -> SealResult<SealClientConfig> {
        let mut config = SealClientConfig {
            server_configs: self.server_configs,
            verify_key_servers: self.verify_key_servers,
            timeout_ms: self.timeout_ms,
            max_retries: self.max_retries,
            #[cfg(feature = "sui-integration")]
            _sui_client_placeholder: self._sui_client_placeholder,
        };
        
        // Apply environment overrides if enabled
        if self.environment_overrides {
            apply_env_overrides(&mut config)?;
        }
        
        // Apply defaults for missing values
        apply_defaults(&mut config);
        
        // Validate the configuration
        validate_config(&config)?;
        
        Ok(config)
    }
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply environment variable overrides to configuration
fn apply_env_overrides(config: &mut SealClientConfig) -> SealResult<()> {
    // Timeout override
    if let Ok(timeout_str) = std::env::var(EnvVars::SEAL_TIMEOUT_MS) {
        let timeout = timeout_str.parse::<u64>()
            .map_err(|_| SealError::configuration("Invalid SEAL_TIMEOUT_MS value"))?;
        config.timeout_ms = Some(timeout);
    }
    
    // Max retries override
    if let Ok(retries_str) = std::env::var(EnvVars::SEAL_MAX_RETRIES) {
        let retries = retries_str.parse::<u8>()
            .map_err(|_| SealError::configuration("Invalid SEAL_MAX_RETRIES value"))?;
        config.max_retries = Some(retries);
    }
    
    // Verification override
    if let Ok(verify_str) = std::env::var(EnvVars::SEAL_VERIFY_SERVERS) {
        let verify = verify_str.parse::<bool>()
            .map_err(|_| SealError::configuration("Invalid SEAL_VERIFY_SERVERS value"))?;
        config.verify_key_servers = Some(verify);
    }
    
    // Server URLs override
    if let Ok(urls_str) = std::env::var(EnvVars::SEAL_SERVER_URLS) {
        let urls: Vec<&str> = urls_str.split(',').collect();
        let mut servers = Vec::new();
        
        for (i, url) in urls.iter().enumerate() {
            let server = KeyServerConfig::new(
                format!("env_server_{}", i),
                1, // Default weight
            ).with_url(url.trim());
            
            servers.push(server);
        }
        
        if !servers.is_empty() {
            config.server_configs = servers;
        }
    }
    
    Ok(())
}

/// Apply default values to configuration
fn apply_defaults(config: &mut SealClientConfig) {
    if config.verify_key_servers.is_none() {
        config.verify_key_servers = Some(Defaults::VERIFY_KEY_SERVERS);
    }
    
    if config.timeout_ms.is_none() {
        config.timeout_ms = Some(Defaults::TIMEOUT_MS);
    }
    
    if config.max_retries.is_none() {
        config.max_retries = Some(Defaults::MAX_RETRIES);
    }
    
    // Use default servers if none configured
    if config.server_configs.is_empty() {
        config.server_configs = crate::servers::mysten_testnet_servers();
    }
}

/// Validate configuration
fn validate_config(config: &SealClientConfig) -> SealResult<()> {
    // Validate the config using validator crate
    config.validate()
        .map_err(|e| SealError::configuration(format!("Validation failed: {}", e)))?;
    
    // Additional custom validations
    
    // Check server count
    if config.server_configs.len() > Defaults::MAX_KEY_SERVERS {
        return Err(SealError::configuration(format!(
            "Too many key servers: {} (max: {})",
            config.server_configs.len(),
            Defaults::MAX_KEY_SERVERS
        )));
    }
    
    // Check for duplicate object IDs
    let mut object_ids = std::collections::HashSet::new();
    for server in &config.server_configs {
        if !object_ids.insert(&server.object_id) {
            return Err(SealError::configuration(format!(
                "Duplicate server object ID: {}",
                server.object_id
            )));
        }
    }
    
    // Validate timeout range
    if let Some(timeout) = config.timeout_ms {
        if timeout < Defaults::MIN_TIMEOUT_MS || timeout > Defaults::MAX_TIMEOUT_MS {
            return Err(SealError::configuration(format!(
                "Timeout {} is out of range ({}-{}ms)",
                timeout,
                Defaults::MIN_TIMEOUT_MS,
                Defaults::MAX_TIMEOUT_MS
            )));
        }
    }
    
    // Check API key consistency
    for server in &config.server_configs {
        let has_key_name = server.api_key_name.is_some();
        let has_key = server.api_key.is_some();
        
        if has_key_name != has_key {
            return Err(SealError::configuration(format!(
                "Server {} must have both API key name and key, or neither",
                server.object_id
            )));
        }
    }
    
    Ok(())
}

/// Load configuration from environment variables
pub fn from_env() -> SealResult<SealClientConfig> {
    ConfigBuilder::new()
        .build()
}

/// Create configuration for production use
pub fn production_config() -> SealResult<SealClientConfig> {
    ConfigBuilder::new()
        .with_servers(crate::servers::mysten_mainnet_servers())
        .with_verification(true)
        .with_timeout_ms(15_000) // Longer timeout for production
        .with_max_retries(5) // More retries for production
        .build()
}

/// Create configuration for testing
pub fn test_config() -> SealResult<SealClientConfig> {
    ConfigBuilder::new()
        .with_servers(crate::servers::mysten_testnet_servers())
        .with_verification(false) // Disable verification for testing
        .with_timeout_ms(5_000) // Shorter timeout for tests
        .with_max_retries(1) // Fewer retries for tests
        .without_env_overrides() // Don't use env vars in tests
        .build()
}

/// Configuration summary for debugging
#[derive(Debug)]
pub struct ConfigSummary {
    /// Number of servers
    pub server_count: usize,
    
    /// Total weight
    pub total_weight: u32,
    
    /// Verification enabled
    pub verify_servers: bool,
    
    /// Timeout setting
    pub timeout_ms: u64,
    
    /// Max retries
    pub max_retries: u8,
    
    /// Server details
    pub servers: Vec<ServerSummary>,
}

/// Individual server summary
#[derive(Debug)]
pub struct ServerSummary {
    /// Object ID
    pub object_id: String,
    
    /// Weight
    pub weight: u32,
    
    /// Has API key
    pub has_api_key: bool,
    
    /// Has custom URL
    pub has_url: bool,
    
    /// Custom timeout
    pub timeout_ms: Option<u64>,
}

impl From<&SealClientConfig> for ConfigSummary {
    fn from(config: &SealClientConfig) -> Self {
        let servers: Vec<ServerSummary> = config.server_configs
            .iter()
            .map(|s| ServerSummary {
                object_id: s.object_id.clone(),
                weight: s.weight,
                has_api_key: s.api_key.is_some(),
                has_url: s.url.is_some(),
                timeout_ms: s.timeout_ms,
            })
            .collect();
        
        let total_weight = config.server_configs
            .iter()
            .map(|s| s.weight)
            .sum();
        
        Self {
            server_count: config.server_configs.len(),
            total_weight,
            verify_servers: config.verify_key_servers.unwrap_or(Defaults::VERIFY_KEY_SERVERS),
            timeout_ms: config.timeout_ms.unwrap_or(Defaults::TIMEOUT_MS),
            max_retries: config.max_retries.unwrap_or(Defaults::MAX_RETRIES),
            servers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = ConfigBuilder::new()
            .add_server(KeyServerConfig::new("0x123", 1))
            .with_verification(false)
            .with_timeout_ms(5000)
            .with_max_retries(2)
            .without_env_overrides()
            .build()
            .unwrap();
        
        assert_eq!(config.server_configs.len(), 1);
        assert_eq!(config.verify_key_servers, Some(false));
        assert_eq!(config.timeout_ms, Some(5000));
        assert_eq!(config.max_retries, Some(2));
    }
    
    #[test]
    fn test_config_validation() {
        // Test duplicate server IDs
        let result = ConfigBuilder::new()
            .add_server(KeyServerConfig::new("0x123", 1))
            .add_server(KeyServerConfig::new("0x123", 1)) // Duplicate
            .without_env_overrides()
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_config_defaults() {
        let config = ConfigBuilder::new()
            .without_env_overrides()
            .build()
            .unwrap();
        
        assert!(!config.server_configs.is_empty()); // Should use default servers
        assert_eq!(config.verify_key_servers, Some(Defaults::VERIFY_KEY_SERVERS));
        assert_eq!(config.timeout_ms, Some(Defaults::TIMEOUT_MS));
        assert_eq!(config.max_retries, Some(Defaults::MAX_RETRIES));
    }
    
    #[test]
    fn test_config_summary() {
        let config = ConfigBuilder::new()
            .add_server(KeyServerConfig::new("0x123", 2))
            .add_server(KeyServerConfig::new("0x456", 3))
            .without_env_overrides()
            .build()
            .unwrap();
        
        let summary = ConfigSummary::from(&config);
        assert_eq!(summary.server_count, 2);
        assert_eq!(summary.total_weight, 5);
    }
}