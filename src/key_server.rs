//! Key server communication and ElGamal key exchange
//!
//! This module handles communication with Seal key servers, including
//! ElGamal key exchange, request formatting, and response processing.
//! It closely mirrors the TypeScript SDK's key-server.ts functionality.

use std::collections::HashMap;
use std::time::Duration;

use base64::{engine::general_purpose, Engine as _};
use reqwest::{Client, Response};
use serde_json::json;
use uuid::Uuid;

use crate::{
    error::{SealError, SealResult},
    session_key::{Certificate, RequestParams, SessionKey},
    types::{DecryptionKeyEntry, FetchKeyRequest, FetchKeyResponse, KeyServerConfig},
    utils::{current_timestamp_ms, generate_request_id, sanitize_object_id, RetryConfig},
};

/// Key server communication client
/// 
/// Handles HTTP communication with Seal servers, including authentication,
/// request formatting, and ElGamal key exchange.
#[derive(Debug)]
pub struct KeyServerClient {
    /// HTTP client for requests
    http_client: Client,
    
    /// Default timeout for requests
    timeout: Duration,
    
    /// Retry configuration
    retry_config: RetryConfig,
    
    /// Request headers template
    default_headers: reqwest::header::HeaderMap,
}

impl KeyServerClient {
    /// Create a new key server client
    pub fn new(timeout_ms: u64, max_retries: u8) -> SealResult<Self> {
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        default_headers.insert(
            reqwest::header::USER_AGENT,
            reqwest::header::HeaderValue::from_static("seal-sdk-rust/0.1.0"),
        );
        default_headers.insert(
            "Client-Sdk-Type",
            reqwest::header::HeaderValue::from_static("rust"),
        );
        default_headers.insert(
            "Client-Sdk-Version", 
            reqwest::header::HeaderValue::from_static("0.1.0"),
        );

        let http_client = Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .default_headers(default_headers.clone())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(10)
            .build()
            .map_err(SealError::from)?;

        let retry_config = RetryConfig {
            max_retries,
            base_delay_ms: 1000,
            max_delay_ms: 30000,
            backoff_multiplier: 2.0,
            jitter: true,
        };

        Ok(Self {
            http_client,
            timeout: Duration::from_millis(timeout_ms),
            retry_config,
            default_headers,
        })
    }

    /// Fetch keys from a single server
    /// 
    /// This matches the TypeScript SDK's fetchKeysForAllIds functionality.
    pub async fn fetch_keys_from_server(
        &self,
        server_config: &KeyServerConfig,
        server_url: &str,
        request_params: &RequestParams,
        certificate: &Certificate,
        ids: &[String],
    ) -> SealResult<HashMap<String, Vec<DecryptionKeyEntry>>> {
        let request_id = generate_request_id();
        
        tracing::debug!(
            request_id = %request_id,
            server_id = %sanitize_object_id(&server_config.object_id),
            server_url = %server_url,
            ids_count = ids.len(),
            "Fetching keys from server"
        );

        // Prepare request body (matches TypeScript SDK FetchKeyRequest)
        let request_body = self.prepare_fetch_request(request_params, certificate)?;

        let mut attempt = 0;
        loop {
            match self.send_fetch_request(
                server_url,
                &request_body,
                &request_id,
                server_config,
            ).await {
                Ok(response) => {
                    let keys = self.process_fetch_response(response, &server_config.object_id).await?;
                    
                    tracing::info!(
                        request_id = %request_id,
                        server_id = %sanitize_object_id(&server_config.object_id),
                        keys_count = keys.values().map(|v| v.len()).sum::<usize>(),
                        attempt = attempt + 1,
                        "Successfully fetched keys from server"
                    );
                    
                    return Ok(keys);
                }
                Err(e) => {
                    attempt += 1;
                    
                    if !e.is_retriable() || !self.retry_config.should_retry(attempt) {
                        tracing::error!(
                            request_id = %request_id,
                            server_id = %sanitize_object_id(&server_config.object_id),
                            error = %e,
                            attempt = attempt,
                            "Failed to fetch keys from server (non-retriable or max retries)"
                        );
                        return Err(e);
                    }

                    let delay_ms = self.retry_config.delay_for_attempt(attempt);
                    tracing::warn!(
                        request_id = %request_id,
                        server_id = %sanitize_object_id(&server_config.object_id),
                        error = %e,
                        attempt = attempt,
                        delay_ms = delay_ms,
                        "Retrying key fetch after error"
                    );

                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }

    /// Prepare fetch key request (matches TypeScript SDK request format)
    fn prepare_fetch_request(
        &self,
        request_params: &RequestParams,
        certificate: &Certificate,
    ) -> SealResult<FetchKeyRequest> {
        // Create PTB (Programmable Transaction Block) as base64
        // In real implementation, this would be actual transaction bytes
        let ptb_base64 = general_purpose::STANDARD.encode(&request_params.enc_key);

        Ok(FetchKeyRequest {
            ptb: ptb_base64,
            enc_key: general_purpose::STANDARD.encode(&request_params.enc_key_pk),
            enc_verification_key: general_purpose::STANDARD.encode(&request_params.enc_verification_key),
            request_signature: request_params.request_signature.clone(),
            certificate: certificate.clone(),
        })
    }

    /// Send HTTP request to server
    async fn send_fetch_request(
        &self,
        server_url: &str,
        request_body: &FetchKeyRequest,
        request_id: &str,
        server_config: &KeyServerConfig,
    ) -> SealResult<Response> {
        let url = format!("{}/v1/fetch_key", server_url.trim_end_matches('/'));
        
        let mut request_builder = self.http_client
            .post(&url)
            .header("Request-Id", request_id)
            .json(request_body);

        // Add API key authentication if configured
        if let (Some(api_key_name), Some(api_key)) = (
            &server_config.api_key_name,
            &server_config.api_key,
        ) {
            request_builder = request_builder.header(api_key_name, api_key.expose_secret());
        }

        // Override timeout if server has custom timeout
        if let Some(timeout_ms) = server_config.timeout_ms {
            request_builder = request_builder.timeout(Duration::from_millis(timeout_ms));
        }

        let response = request_builder
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    SealError::Timeout {
                        message: format!("Request to {} timed out", server_url),
                    }
                } else if e.is_connect() {
                    SealError::Network {
                        message: format!("Failed to connect to {}: {}", server_url, e),
                    }
                } else {
                    SealError::ServerCommunication {
                        server_url: server_url.to_string(),
                        message: e.to_string(),
                        status_code: None,
                    }
                }
            })?;

        // Check HTTP status
        let status = response.status();
        if !status.is_success() {
            return Err(SealError::ServerCommunication {
                server_url: server_url.to_string(),
                message: format!("HTTP {}: {}", status.as_u16(), status.canonical_reason().unwrap_or("Unknown")),
                status_code: Some(status.as_u16()),
            });
        }

        Ok(response)
    }

    /// Process server response and extract keys
    async fn process_fetch_response(
        &self,
        response: Response,
        server_object_id: &str,
    ) -> SealResult<HashMap<String, Vec<DecryptionKeyEntry>>> {
        let response_text = response
            .text()
            .await
            .map_err(|e| SealError::ServerCommunication {
                server_url: "unknown".to_string(),
                message: format!("Failed to read response body: {}", e),
                status_code: None,
            })?;

        let fetch_response: FetchKeyResponse = serde_json::from_str(&response_text)
            .map_err(|e| SealError::ServerCommunication {
                server_url: "unknown".to_string(),
                message: format!("Invalid JSON response: {}", e),
                status_code: None,
            })?;

        // Process ElGamal encrypted keys
        let mut result = HashMap::new();
        let mut keys_for_server = Vec::new();

        for entry in fetch_response.decryption_keys {
            if entry.encrypted_key.len() != 2 {
                tracing::warn!(
                    server_id = %sanitize_object_id(server_object_id),
                    "Skipping invalid encrypted key entry (wrong format)"
                );
                continue;
            }

            // Validate base64 format
            if general_purpose::STANDARD.decode(&entry.encrypted_key[0]).is_err() ||
               general_purpose::STANDARD.decode(&entry.encrypted_key[1]).is_err() {
                tracing::warn!(
                    server_id = %sanitize_object_id(server_object_id),
                    "Skipping invalid encrypted key entry (invalid base64)"
                );
                continue;
            }

            keys_for_server.push(entry);
        }

        if !keys_for_server.is_empty() {
            result.insert(server_object_id.to_string(), keys_for_server);
        }

        Ok(result)
    }

    /// Decrypt ElGamal encrypted keys
    /// 
    /// This is a simplified implementation. In production, you would use
    /// proper ElGamal decryption with the ephemeral private key.
    pub fn decrypt_elgamal_keys(
        &self,
        encrypted_keys: &[DecryptionKeyEntry],
        ephemeral_private_key: &[u8],
    ) -> SealResult<Vec<Vec<u8>>> {
        let mut decrypted_keys = Vec::new();

        for entry in encrypted_keys {
            if entry.encrypted_key.len() != 2 {
                continue;
            }

            // Decode ElGamal encrypted key components [r, c]
            let encrypted_r = general_purpose::STANDARD
                .decode(&entry.encrypted_key[0])
                .map_err(SealError::from)?;
            let encrypted_c = general_purpose::STANDARD
                .decode(&entry.encrypted_key[1])
                .map_err(SealError::from)?;

            // ElGamal decryption: decrypt using ephemeral private key
            // In production: use actual ElGamal decryption algorithm
            // For now, we use a simplified approach
            let mut decrypted_key = encrypted_c.clone();
            
            // XOR with private key (simplified decryption)
            for (i, byte) in ephemeral_private_key.iter().enumerate() {
                if i < decrypted_key.len() {
                    decrypted_key[i] ^= byte;
                }
            }

            decrypted_keys.push(decrypted_key);
        }

        Ok(decrypted_keys)
    }

    /// Health check for a server
    pub async fn health_check(&self, server_url: &str) -> SealResult<Duration> {
        let start = std::time::Instant::now();
        let url = format!("{}/health", server_url.trim_end_matches('/'));
        
        let response = self.http_client
            .get(&url)
            .timeout(Duration::from_secs(5)) // Short timeout for health checks
            .send()
            .await
            .map_err(SealError::from)?;

        if response.status().is_success() {
            Ok(start.elapsed())
        } else {
            Err(SealError::ServerCommunication {
                server_url: server_url.to_string(),
                message: format!("Health check failed: HTTP {}", response.status()),
                status_code: Some(response.status().as_u16()),
            })
        }
    }

    /// Update default headers
    pub fn set_default_header(&mut self, name: &str, value: &str) -> SealResult<()> {
        let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| SealError::configuration(format!("Invalid header name: {}", e)))?;
        let header_value = reqwest::header::HeaderValue::from_str(value)
            .map_err(|e| SealError::configuration(format!("Invalid header value: {}", e)))?;
        
        self.default_headers.insert(header_name, header_value);
        Ok(())
    }

    /// Get client statistics
    pub fn get_stats(&self) -> KeyServerClientStats {
        KeyServerClientStats {
            timeout_ms: self.timeout.as_millis() as u64,
            max_retries: self.retry_config.max_retries,
            base_delay_ms: self.retry_config.base_delay_ms,
            max_delay_ms: self.retry_config.max_delay_ms,
        }
    }
}

/// Statistics about the key server client
#[derive(Debug, Clone)]
pub struct KeyServerClientStats {
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
    
    /// Maximum retry attempts
    pub max_retries: u8,
    
    /// Base retry delay
    pub base_delay_ms: u64,
    
    /// Maximum retry delay  
    pub max_delay_ms: u64,
}

/// Server selection strategy for load balancing
#[derive(Debug, Clone)]
pub enum ServerSelectionStrategy {
    /// Use servers in order until threshold is met
    Sequential,
    
    /// Select servers randomly
    Random,
    
    /// Select servers by weight
    Weighted,
    
    /// Select fastest responding servers first
    LatencyBased,
}

impl Default for ServerSelectionStrategy {
    fn default() -> Self {
        Self::Weighted
    }
}

/// Server selector for choosing which servers to use
#[derive(Debug)]
pub struct ServerSelector {
    strategy: ServerSelectionStrategy,
    server_health: HashMap<String, Duration>, // object_id -> last response time
}

impl ServerSelector {
    /// Create new server selector
    pub fn new(strategy: ServerSelectionStrategy) -> Self {
        Self {
            strategy,
            server_health: HashMap::new(),
        }
    }

    /// Update server health information
    pub fn update_health(&mut self, object_id: String, response_time: Duration) {
        self.server_health.insert(object_id, response_time);
    }

    /// Remove unhealthy server
    pub fn mark_unhealthy(&mut self, object_id: &str) {
        self.server_health.remove(object_id);
    }

    /// Select servers for key fetching based on strategy and threshold
    pub fn select_servers(
        &self,
        available_servers: &[KeyServerConfig],
        threshold: u8,
    ) -> SealResult<Vec<KeyServerConfig>> {
        if available_servers.len() < threshold as usize {
            return Err(SealError::InvalidThreshold {
                required: threshold,
                available: available_servers.len() as u8,
            });
        }

        let mut selected: Vec<KeyServerConfig> = match self.strategy {
            ServerSelectionStrategy::Sequential => {
                available_servers.iter().take(threshold as usize).cloned().collect()
            }
            ServerSelectionStrategy::Random => {
                use rand::seq::SliceRandom;
                let mut rng = rand::thread_rng();
                let mut servers = available_servers.to_vec();
                servers.shuffle(&mut rng);
                servers.into_iter().take(threshold as usize).collect()
            }
            ServerSelectionStrategy::Weighted => {
                // Select servers with highest weights
                let mut servers = available_servers.to_vec();
                servers.sort_by(|a, b| b.weight.cmp(&a.weight));
                servers.into_iter().take(threshold as usize).collect()
            }
            ServerSelectionStrategy::LatencyBased => {
                // Select servers with best response times
                let mut servers_with_latency: Vec<_> = available_servers
                    .iter()
                    .filter_map(|s| {
                        self.server_health
                            .get(&s.object_id)
                            .map(|latency| (s.clone(), *latency))
                    })
                    .collect();

                servers_with_latency.sort_by_key(|(_, latency)| *latency);
                
                let selected_count = threshold.min(servers_with_latency.len() as u8) as usize;
                servers_with_latency
                    .into_iter()
                    .take(selected_count)
                    .map(|(server, _)| server)
                    .collect()
            }
        };

        // If we don't have enough servers (e.g., for latency-based with no health data),
        // fall back to sequential selection
        if selected.len() < threshold as usize {
            selected = available_servers.iter().take(threshold as usize).cloned().collect();
        }

        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretString;

    #[test]
    fn test_key_server_client_creation() {
        let client = KeyServerClient::new(10000, 3).unwrap();
        let stats = client.get_stats();
        
        assert_eq!(stats.timeout_ms, 10000);
        assert_eq!(stats.max_retries, 3);
    }

    #[test] 
    fn test_server_selector_sequential() {
        let selector = ServerSelector::new(ServerSelectionStrategy::Sequential);
        let servers = vec![
            KeyServerConfig::new("0x1", 1),
            KeyServerConfig::new("0x2", 2), 
            KeyServerConfig::new("0x3", 3),
        ];

        let selected = selector.select_servers(&servers, 2).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].object_id, "0x1");
        assert_eq!(selected[1].object_id, "0x2");
    }

    #[test]
    fn test_server_selector_weighted() {
        let selector = ServerSelector::new(ServerSelectionStrategy::Weighted);
        let servers = vec![
            KeyServerConfig::new("0x1", 1),
            KeyServerConfig::new("0x2", 3), // Highest weight
            KeyServerConfig::new("0x3", 2),
        ];

        let selected = selector.select_servers(&servers, 2).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].object_id, "0x2"); // Highest weight first
        assert_eq!(selected[1].object_id, "0x3"); // Second highest weight
    }

    #[test]
    fn test_server_selector_invalid_threshold() {
        let selector = ServerSelector::new(ServerSelectionStrategy::Sequential);
        let servers = vec![KeyServerConfig::new("0x1", 1)];

        let result = selector.select_servers(&servers, 2); // Need 2, have 1
        assert!(matches!(result, Err(SealError::InvalidThreshold { .. })));
    }
}