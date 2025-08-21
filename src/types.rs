//! Type definitions for the Seal SDK
//!
//! This module contains all the types used by the SDK, matching the
//! TypeScript SDK patterns while leveraging Rust's type system.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use validator::Validate;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::session_key::SessionKey;

/// Key cache key format: "fullId:objectId"
pub type KeyCacheKey = String;

/// Options for encrypting data
#[derive(Debug, Clone, Validate)]
pub struct EncryptOptions {
    /// Package ID for the encryption
    #[validate(length(min = 1, message = "Package ID cannot be empty"))]
    pub package_id: String,
    
    /// Identity/ID for the encrypted object  
    #[validate(length(min = 1, message = "ID cannot be empty"))]
    pub id: String,
    
    /// Data to encrypt
    #[validate(length(min = 1, message = "Data cannot be empty"))]
    pub data: Vec<u8>,
    
    /// Additional authenticated data (optional)
    pub aad: Option<Vec<u8>>,
    
    /// Threshold for decryption
    #[validate(range(min = 1, max = 255, message = "Threshold must be between 1 and 255"))]
    pub threshold: u8,
}

/// Result of encryption operation
#[derive(Debug, Clone)]
pub struct EncryptResult {
    /// Encrypted object as bytes
    pub encrypted_object: Vec<u8>,
    
    /// Symmetric key used for encryption
    pub symmetric_key: Vec<u8>,
    
    /// Metadata about the encryption
    pub metadata: EncryptionMetadata,
}

/// Metadata about encryption operation
#[derive(Debug, Clone)]
pub struct EncryptionMetadata {
    /// Package ID used
    pub package_id: String,
    
    /// Identity used
    pub id: String,
    
    /// Threshold used
    pub threshold: u8,
    
    /// Number of key servers used
    pub key_server_count: usize,
    
    /// Encryption timestamp
    pub encrypted_at: chrono::DateTime<chrono::Utc>,
}

/// Options for decrypting data
#[derive(Debug)]
pub struct DecryptOptions {
    /// Encrypted data to decrypt
    pub data: Vec<u8>,
    
    /// Session key for server authentication
    pub session_key: SessionKey,
    
    /// Transaction bytes for server verification
    pub tx_bytes: Vec<u8>,
    
    /// Whether to check share consistency (optional)
    pub check_share_consistency: Option<bool>,
}

/// Options for fetching keys from servers
#[derive(Debug, Clone)]
pub struct FetchKeysOptions {
    /// List of identity IDs to fetch keys for
    pub ids: Vec<String>,
    
    /// Transaction bytes for verification
    pub tx_bytes: Vec<u8>,
    
    /// Session key for authentication
    pub session_key: SessionKey,
    
    /// Threshold for key reconstruction
    pub threshold: u8,
}

/// Options for getting derived keys
#[derive(Debug, Clone)]
pub struct DerivedKeysOptions {
    /// Identity ID
    pub id: String,
    
    /// Transaction bytes
    pub tx_bytes: Vec<u8>,
    
    /// Session key
    pub session_key: SessionKey,
    
    /// Threshold
    pub threshold: u8,
}

/// Key server configuration
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct KeyServerConfig {
    /// Object ID of the key server on Sui
    #[validate(length(min = 1, message = "Object ID cannot be empty"))]
    pub object_id: String,
    
    /// Weight of the server for threshold calculations
    #[validate(range(min = 1, message = "Weight must be at least 1"))]
    pub weight: u32,
    
    /// API key name (optional)
    pub api_key_name: Option<String>,
    
    /// API key value (optional)
    #[serde(skip_serializing)]
    pub api_key: Option<SecretString>,
    
    /// Server URL (optional, can be resolved from object_id)
    #[validate(url(message = "Invalid server URL"))]
    pub url: Option<String>,
    
    /// Request timeout in milliseconds (optional)
    #[validate(range(min = 100, max = 300000, message = "Timeout must be between 100ms and 5 minutes"))]
    pub timeout_ms: Option<u64>,
}

impl KeyServerConfig {
    /// Create a new server config with just object_id and weight
    pub fn new(object_id: impl Into<String>, weight: u32) -> Self {
        Self {
            object_id: object_id.into(),
            weight,
            api_key_name: None,
            api_key: None,
            url: None,
            timeout_ms: None,
        }
    }
    
    /// Set API key credentials
    pub fn with_api_key(mut self, name: impl Into<String>, key: impl Into<String>) -> Self {
        self.api_key_name = Some(name.into());
        self.api_key = Some(SecretString::new(key.into()));
        self
    }
    
    /// Set server URL
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }
    
    /// Set timeout
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }
}

/// Secure string type that zeroizes on drop
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Create a new secret string
    pub fn new(value: String) -> Self {
        Self(value)
    }
    
    /// Get the secret value
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(SecretString::new(value))
    }
}

/// Request for fetching keys from server
#[derive(Debug, Clone, Serialize)]
pub struct FetchKeyRequest {
    /// Programmable Transaction Block as base64
    pub ptb: String,
    
    /// Ephemeral encryption key as base64
    pub enc_key: String,
    
    /// Encryption verification key as base64  
    pub enc_verification_key: String,
    
    /// Request signature as base64
    pub request_signature: String,
    
    /// Authentication certificate
    pub certificate: crate::session_key::Certificate,
}

/// Response from fetching keys from server
#[derive(Debug, Clone, Deserialize)]
pub struct FetchKeyResponse {
    /// List of encrypted decryption keys
    pub decryption_keys: Vec<DecryptionKeyEntry>,
}

/// Individual decryption key entry from server
#[derive(Debug, Clone, Deserialize)]
pub struct DecryptionKeyEntry {
    /// Key ID
    pub id: Vec<u8>,
    
    /// ElGamal encrypted key [r, c]
    pub encrypted_key: [String; 2],
}

/// Client configuration
#[derive(Debug, Clone, Validate)]
pub struct SealClientConfig {
    /// List of key server configurations
    #[validate(length(min = 1, message = "At least one key server must be configured"))]
    pub server_configs: Vec<KeyServerConfig>,
    
    /// Whether to verify key servers (optional, default: true)
    pub verify_key_servers: Option<bool>,
    
    /// Default timeout for requests in milliseconds (optional, default: 10000)
    #[validate(range(min = 100, max = 300000, message = "Timeout must be between 100ms and 5 minutes"))]
    pub timeout_ms: Option<u64>,
    
    /// Maximum number of retries for failed requests (optional, default: 3)
    #[validate(range(max = 10, message = "Max retries must be 10 or less"))]
    pub max_retries: Option<u8>,
    
    /// Sui client for blockchain operations (placeholder for future integration)
    #[cfg(feature = "sui-integration")]
    pub _sui_client_placeholder: Option<()>,
}

impl SealClientConfig {
    /// Create a new client config with the given server configurations
    pub fn new(server_configs: Vec<KeyServerConfig>) -> Self {
        Self {
            server_configs,
            verify_key_servers: None,
            timeout_ms: None,
            max_retries: None,
            #[cfg(feature = "sui-integration")]
            _sui_client_placeholder: None,
        }
    }
    
    /// Set verification of key servers
    pub fn with_verification(mut self, verify: bool) -> Self {
        self.verify_key_servers = Some(verify);
        self
    }
    
    /// Set default timeout
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }
    
    /// Set max retries
    pub fn with_max_retries(mut self, max_retries: u8) -> Self {
        self.max_retries = Some(max_retries);
        self
    }
    
    // Note: Sui client integration will be added when sui-sdk is available
}

impl Default for SealClientConfig {
    fn default() -> Self {
        Self {
            server_configs: crate::servers::mysten_testnet_servers(),
            verify_key_servers: Some(true),
            timeout_ms: Some(10000), // 10 seconds
            max_retries: Some(3),
            #[cfg(feature = "sui-integration")]
            _sui_client_placeholder: None,
        }
    }
}

/// Statistics about client operations
#[derive(Debug, Clone, Default)]
pub struct ClientStats {
    /// Total encrypt operations
    pub encryptions: u64,
    
    /// Total decrypt operations  
    pub decryptions: u64,
    
    /// Total key fetch operations
    pub key_fetches: u64,
    
    /// Failed operations
    pub failures: u64,
    
    /// Cache hits
    pub cache_hits: u64,
    
    /// Cache misses
    pub cache_misses: u64,
}

/// Server health information
#[derive(Debug, Clone)]
pub struct ServerHealth {
    /// Server object ID
    pub object_id: String,
    
    /// Whether server is healthy
    pub healthy: bool,
    
    /// Last check timestamp
    pub last_check: chrono::DateTime<chrono::Utc>,
    
    /// Response time in milliseconds
    pub response_time_ms: Option<u64>,
    
    /// Error message if unhealthy
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_options_validation() {
        let valid_options = EncryptOptions {
            package_id: "0x123".to_string(),
            id: "test".to_string(),
            data: vec![1, 2, 3],
            aad: None,
            threshold: 2,
        };
        assert!(valid_options.validate().is_ok());

        let invalid_options = EncryptOptions {
            package_id: "".to_string(), // Empty package_id
            id: "test".to_string(),
            data: vec![],               // Empty data
            aad: None,
            threshold: 0,               // Invalid threshold
        };
        assert!(invalid_options.validate().is_err());
    }

    #[test]
    fn test_server_config_builder() {
        let config = KeyServerConfig::new("0x123", 1)
            .with_url("https://example.com")
            .with_timeout_ms(5000)
            .with_api_key("key1", "secret");

        assert_eq!(config.object_id, "0x123");
        assert_eq!(config.weight, 1);
        assert_eq!(config.url, Some("https://example.com".to_string()));
        assert_eq!(config.timeout_ms, Some(5000));
        assert!(config.api_key.is_some());
    }

    #[test]
    fn test_secret_string_zeroize() {
        let mut secret = SecretString::new("sensitive_data".to_string());
        assert_eq!(secret.expose_secret(), "sensitive_data");
        
        secret.zeroize();
        // After zeroize, the content should be cleared
        assert_eq!(secret.expose_secret(), "");
    }
}