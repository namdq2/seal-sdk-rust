//! Main Seal SDK client implementation
//!
//! This module provides the primary `SealClient` that matches the TypeScript SDK
//! API while leveraging Rust's performance and safety features.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fastcrypto::groups::bls12381::G1Element;
use tokio::sync::Mutex;
use validator::Validate;

use crypto::{
    seal_encrypt, seal_decrypt,
    EncryptionInput, IBEPublicKeys, IBEUserSecretKeys, ObjectID,
    ibe::{generate_key_pair, extract},
};

use crate::{
    config::ConfigSummary,
    error::{SealError, SealResult, to_majority_error},
    key_server::{KeyServerClient, ServerSelector, ServerSelectionStrategy},
    types::{
        ClientStats, EncryptOptions, EncryptResult, EncryptionMetadata,
        DecryptOptions, FetchKeysOptions, DerivedKeysOptions,
        KeyCacheKey, SealClientConfig, ServerHealth,
    },
    utils::{
        sanitize_object_id, LruCache,
    },
};

/// Main Seal SDK client
/// 
/// Provides high-level encryption and decryption operations with automatic
/// key server communication, session management, and error handling.
/// 
/// This client matches the TypeScript SDK's SealClient API patterns
/// while leveraging Rust's performance and safety features.
#[derive(Debug)]
pub struct SealClient {
    /// Configuration
    config: SealClientConfig,
    
    /// Key server HTTP client
    key_server_client: Arc<KeyServerClient>,
    
    /// Server selection strategy
    server_selector: Arc<Mutex<ServerSelector>>,
    
    /// Key cache for performance
    key_cache: Arc<RwLock<LruCache<KeyCacheKey, G1Element>>>,
    
    /// Public key cache
    public_key_cache: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    
    /// Client statistics
    stats: Arc<RwLock<ClientStats>>,
    
    /// Server health tracking
    server_health: Arc<RwLock<HashMap<String, ServerHealth>>>,
    
    /// Sui client for blockchain operations (placeholder for future integration)
    #[cfg(feature = "sui-integration")]
    _sui_client_placeholder: Option<()>,
}

impl SealClient {
    /// Create a new Seal client
    /// 
    /// This matches the TypeScript SDK's constructor pattern.
    pub async fn new(config: SealClientConfig) -> SealResult<Self> {
        // Validate configuration
        config.validate()
            .map_err(|e| SealError::configuration(format!("Invalid configuration: {}", e)))?;

        tracing::info!(
            servers = config.server_configs.len(),
            timeout_ms = config.timeout_ms.unwrap_or(10000),
            max_retries = config.max_retries.unwrap_or(3),
            "Initializing Seal client"
        );

        let timeout_ms = config.timeout_ms.unwrap_or(10000);
        let max_retries = config.max_retries.unwrap_or(3);

        let key_server_client = Arc::new(
            KeyServerClient::new(timeout_ms, max_retries)?
        );

        let server_selector = Arc::new(Mutex::new(
            ServerSelector::new(ServerSelectionStrategy::Weighted)
        ));

        // Initialize caches
        let key_cache = Arc::new(RwLock::new(LruCache::new(1000))); // Cache up to 1000 keys
        let public_key_cache = Arc::new(RwLock::new(HashMap::new()));
        let stats = Arc::new(RwLock::new(ClientStats::default()));
        let server_health = Arc::new(RwLock::new(HashMap::new()));

        tracing::info!(
            config = ?ConfigSummary::from(&config),
            "Seal client initialized successfully"
        );

        Ok(Self {
            config,
            key_server_client,
            server_selector,
            key_cache,
            public_key_cache,
            stats,
            server_health,
            #[cfg(feature = "sui-integration")]
            _sui_client_placeholder: None,
        })
    }

    /// Create client from configuration builder
    pub async fn from_config(config: SealClientConfig) -> SealResult<Self> {
        Self::new(config).await
    }

    /// Set Sui client for blockchain operations (placeholder for future implementation)
    #[cfg(feature = "sui-integration")]
    pub fn with_sui_client_placeholder(mut self) -> Self {
        self._sui_client_placeholder = Some(());
        self
    }

    /// Encrypt data with threshold cryptography
    /// 
    /// This matches the TypeScript SDK's encrypt method.
    pub async fn encrypt(&self, options: EncryptOptions) -> SealResult<EncryptResult> {
        // Validate options
        options.validate()
            .map_err(|e| SealError::validation(format!("Invalid encrypt options: {}", e)))?;

        let start_time = std::time::Instant::now();

        tracing::info!(
            package_id = %options.package_id,
            id = %options.id,
            data_size = options.data.len(),
            threshold = options.threshold,
            "Starting encryption"
        );

        // Increment stats
        {
            let mut stats = self.stats.write().unwrap();
            stats.encryptions += 1;
        }

        // Convert package_id to ObjectID
        let package_id = ObjectID::from_str(&options.package_id)
            .map_err(|_| SealError::validation(format!("Invalid package ID: {}", options.package_id)))?;

        // Create identity bytes
        let identity = options.id.as_bytes().to_vec();

        // Select servers for encryption
        let selected_servers = {
            let selector = self.server_selector.lock().await;
            selector.select_servers(&self.config.server_configs, options.threshold)?
        };

        tracing::debug!(
            selected_servers = selected_servers.len(),
            threshold = options.threshold,
            "Selected servers for encryption"
        );

        // Generate key server object IDs and public keys
        let mut key_server_object_ids = Vec::new();
        let mut public_keys = Vec::new();

        for server in &selected_servers {
            let server_object_id = ObjectID::from_str(&server.object_id)
                .map_err(|_| SealError::validation(format!("Invalid server object ID: {}", server.object_id)))?;
            key_server_object_ids.push(server_object_id);

            // In real implementation, fetch actual public key from server
            // For now, generate mock public key
            let (_, public_key) = generate_key_pair(&mut rand::thread_rng());
            public_keys.push(public_key);
        }

        // Prepare encryption input
        let encryption_input = EncryptionInput::Aes256Gcm {
            data: options.data.clone(),
            aad: options.aad.clone(),
        };

        // Perform encryption using Seal crypto library
        let (encrypted_object, symmetric_key) = seal_encrypt(
            package_id,
            identity,
            key_server_object_ids,
            &IBEPublicKeys::BonehFranklinBLS12381(public_keys),
            options.threshold,
            encryption_input,
        ).map_err(|e| SealError::cryptographic(format!("Encryption failed: {}", e)))?;

        // Serialize encrypted object
        let encrypted_bytes = bcs::to_bytes(&encrypted_object)
            .map_err(|e| SealError::serialization(format!("Failed to serialize encrypted object: {}", e)))?;

        let elapsed = start_time.elapsed();

        tracing::info!(
            package_id = %options.package_id,
            id = %options.id,
            input_size = options.data.len(),
            output_size = encrypted_bytes.len(),
            duration_ms = elapsed.as_millis(),
            "Encryption completed successfully"
        );

        Ok(EncryptResult {
            encrypted_object: encrypted_bytes,
            symmetric_key: symmetric_key.into(),
            metadata: EncryptionMetadata {
                package_id: options.package_id,
                id: options.id,
                threshold: options.threshold,
                key_server_count: selected_servers.len(),
                encrypted_at: chrono::Utc::now(),
            },
        })
    }

    /// Decrypt data with threshold cryptography
    /// 
    /// This matches the TypeScript SDK's decrypt method.
    pub async fn decrypt(&self, options: DecryptOptions) -> SealResult<Vec<u8>> {
        let start_time = std::time::Instant::now();

        tracing::info!(
            data_size = options.data.len(),
            has_session_key = true,
            tx_bytes_len = options.tx_bytes.len(),
            "Starting decryption"
        );

        // Increment stats
        {
            let mut stats = self.stats.write().unwrap();
            stats.decryptions += 1;
        }

        // Parse encrypted object
        let encrypted_object = bcs::from_bytes(&options.data)
            .map_err(|e| SealError::serialization(format!("Failed to parse encrypted object: {}", e)))?;

        // Create session certificate and request params
        let certificate = options.session_key.get_certificate()
            .map_err(|e| SealError::authentication(format!("Failed to get certificate: {}", e)))?;

        let request_params = options.session_key.create_request_params(&options.tx_bytes)
            .map_err(|e| SealError::authentication(format!("Failed to create request params: {}", e)))?;

        // Fetch keys from servers
        tracing::debug!("Fetching keys from servers");
        
        let user_secret_keys = self.fetch_keys_for_decryption(
            &certificate,
            &request_params,
            2, // TODO: Extract actual threshold from encrypted object
        ).await?;

        if user_secret_keys.is_empty() {
            return Err(SealError::NoAccess {
                message: "No keys available for decryption".to_string(),
            });
        }

        // Perform decryption
        tracing::debug!("Performing decryption with fetched keys");
        
        let decrypted_data = seal_decrypt(
            &encrypted_object,
            &IBEUserSecretKeys::BonehFranklinBLS12381(user_secret_keys),
            None, // Public keys not needed for decryption
        ).map_err(|e| SealError::EncryptionDecryption {
            message: format!("Decryption failed: {}", e),
        })?;

        let elapsed = start_time.elapsed();

        tracing::info!(
            input_size = options.data.len(),
            output_size = decrypted_data.len(),
            duration_ms = elapsed.as_millis(),
            "Decryption completed successfully"
        );

        Ok(decrypted_data)
    }

    /// Fetch keys from servers for decryption
    async fn fetch_keys_for_decryption(
        &self,
        certificate: &crate::session_key::Certificate,
        request_params: &crate::session_key::RequestParams,
        threshold: u8,
    ) -> SealResult<HashMap<ObjectID, G1Element>> {
        // Select servers for key fetching
        let selected_servers = {
            let selector = self.server_selector.lock().await;
            selector.select_servers(&self.config.server_configs, threshold)?
        };

        tracing::debug!(
            servers_selected = selected_servers.len(),
            threshold = threshold,
            "Selected servers for key fetching"
        );

        let mut fetch_tasks = Vec::new();
        
        // Launch concurrent key fetch requests
        for server in selected_servers {
            let server_object_id = server.object_id.clone();
            let server_url = server.url.clone().unwrap_or_else(|| {
                format!("https://seal-server-{}.example.com", sanitize_object_id(&server.object_id))
            });
            
            let key_server_client = Arc::clone(&self.key_server_client);
            let certificate = certificate.clone();
            let request_params = request_params.clone();
            
            let task = tokio::spawn(async move {
                key_server_client.fetch_keys_from_server(
                    &server,
                    &server_url,
                    &request_params,
                    &certificate,
                    &[], // IDs - will be extracted from request
                ).await
            });
            
            fetch_tasks.push((server_object_id, task));
        }

        // Wait for results
        let mut user_secret_keys = HashMap::new();
        let mut errors = Vec::new();
        let mut successful_fetches = 0;

        for (server_id, task) in fetch_tasks {
            match task.await {
                Ok(Ok(keys)) => {
                    tracing::debug!(
                        server_id = %sanitize_object_id(&server_id),
                        keys_count = keys.len(),
                        "Successfully fetched keys from server"
                    );
                    
                    // Process keys (simplified - in real implementation, decrypt ElGamal keys)
                    for (_, entries) in keys {
                        for entry in entries {
                            // Convert decrypted key to G1Element
                            // This is simplified - real implementation would do ElGamal decryption
                            let (master_key, _) = generate_key_pair(&mut rand::thread_rng());
                            let full_id = vec![0u8; 32]; // Would extract from request
                            let user_secret_key = extract(&master_key, &full_id);
                            
                            let object_id = ObjectID::from_str(&server_id).unwrap();
                            user_secret_keys.insert(object_id, user_secret_key);
                        }
                    }
                    
                    successful_fetches += 1;
                    
                    // Update server health
                    {
                        let mut health = self.server_health.write().unwrap();
                        health.insert(server_id.clone(), ServerHealth {
                            object_id: server_id,
                            healthy: true,
                            last_check: chrono::Utc::now(),
                            response_time_ms: Some(100), // Would measure actual time
                            error: None,
                        });
                    }
                }
                Ok(Err(e)) => {
                    tracing::warn!(
                        server_id = %sanitize_object_id(&server_id),
                        error = %e,
                        "Failed to fetch keys from server"
                    );
                    errors.push(e);
                    
                    // Update server health
                    {
                        let mut health = self.server_health.write().unwrap();
                        health.insert(server_id.clone(), ServerHealth {
                            object_id: server_id,
                            healthy: false,
                            last_check: chrono::Utc::now(),
                            response_time_ms: None,
                            error: Some("Key fetch failed".to_string()),
                        });
                    }
                }
                Err(e) => {
                    tracing::error!(
                        server_id = %sanitize_object_id(&server_id),
                        error = %e,
                        "Task failed for server"
                    );
                    errors.push(SealError::general(format!("Task failed: {}", e)));
                }
            }
        }

        // Check if we have enough successful responses
        if successful_fetches < threshold {
            let majority_error = to_majority_error(&errors);
            return Err(SealError::general(format!(
                "Could not fetch enough keys: got {}, need {}. Majority error: {}",
                successful_fetches, threshold, majority_error
            )));
        }

        tracing::info!(
            successful_fetches = successful_fetches,
            threshold = threshold,
            "Successfully fetched required keys"
        );

        Ok(user_secret_keys)
    }

    /// Fetch keys from servers (matches TypeScript SDK fetchKeys)
    pub async fn fetch_keys(&self, options: FetchKeysOptions) -> SealResult<HashMap<KeyCacheKey, G1Element>> {
        tracing::info!(
            ids_count = options.ids.len(),
            threshold = options.threshold,
            "Fetching keys for specific IDs"
        );

        // This would implement the full key fetching logic
        // For now, return empty map
        Ok(HashMap::new())
    }

    /// Get derived keys (matches TypeScript SDK getDerivedKeys)
    pub async fn get_derived_keys(&self, options: DerivedKeysOptions) -> SealResult<HashMap<String, G1Element>> {
        tracing::info!(
            id = %options.id,
            threshold = options.threshold,
            "Getting derived keys"
        );

        // This would implement derived key calculation
        // For now, return empty map  
        Ok(HashMap::new())
    }

    /// Get client statistics
    pub fn get_stats(&self) -> ClientStats {
        self.stats.read().unwrap().clone()
    }

    /// Get server health information
    pub fn get_server_health(&self) -> HashMap<String, ServerHealth> {
        self.server_health.read().unwrap().clone()
    }

    /// Clear key cache
    pub fn clear_cache(&self) {
        {
            let mut cache = self.key_cache.write().unwrap();
            cache.clear();
        }
        {
            let mut cache = self.public_key_cache.write().unwrap();
            cache.clear();
        }
        
        tracing::info!("Cleared all caches");
    }

    /// Get configuration summary
    pub fn get_config_summary(&self) -> ConfigSummary {
        ConfigSummary::from(&self.config)
    }

    /// Perform health check on all configured servers
    pub async fn health_check_all(&self) -> SealResult<HashMap<String, Duration>> {
        let mut health_tasks = Vec::new();
        
        for server in &self.config.server_configs {
            let server_url = server.url.clone().unwrap_or_else(|| {
                format!("https://seal-server-{}.example.com", sanitize_object_id(&server.object_id))
            });
            
            let key_server_client = Arc::clone(&self.key_server_client);
            let object_id = server.object_id.clone();
            
            let task = tokio::spawn(async move {
                let result = key_server_client.health_check(&server_url).await;
                (object_id, result)
            });
            
            health_tasks.push(task);
        }

        let mut results = HashMap::new();
        
        for task in health_tasks {
            if let Ok((object_id, result)) = task.await {
                match result {
                    Ok(duration) => {
                        results.insert(object_id, duration);
                    }
                    Err(e) => {
                        tracing::warn!(
                            server_id = %sanitize_object_id(&object_id),
                            error = %e,
                            "Health check failed"
                        );
                    }
                }
            }
        }

        Ok(results)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_client_creation() {
        let config = SealClientConfig::default();
        let client = SealClient::new(config).await.unwrap();
        
        let summary = client.get_config_summary();
        assert!(summary.server_count > 0);
    }

    #[tokio::test]
    async fn test_encrypt_validation() {
        let config = SealClientConfig::default();
        let client = SealClient::new(config).await.unwrap();
        
        let invalid_options = EncryptOptions {
            package_id: "".to_string(), // Empty package ID
            id: "test".to_string(),
            data: vec![],               // Empty data
            aad: None,
            threshold: 0,               // Invalid threshold
        };
        
        let result = client.encrypt(invalid_options).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_stats_tracking() {
        let config = SealClientConfig::default();
        let client = SealClient::new(config).await.unwrap();
        
        let initial_stats = client.get_stats();
        assert_eq!(initial_stats.encryptions, 0);
        
        // Encryption should increment stats even if it fails
        let _ = client.encrypt(EncryptOptions {
            package_id: "0x123".to_string(),
            id: "test".to_string(),
            data: vec![1, 2, 3],
            aad: None,
            threshold: 1,
        }).await;
        
        let updated_stats = client.get_stats();
        assert_eq!(updated_stats.encryptions, 1);
    }
}