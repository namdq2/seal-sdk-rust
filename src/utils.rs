//! Utility functions for the Seal SDK
//!
//! This module provides common utility functions used throughout the SDK,
//! including ID generation, formatting, validation, and crypto helpers.

use base64::{engine::general_purpose, Engine as _};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{SealError, SealResult};

/// Create a full ID by combining package ID and identity
/// 
/// This matches the TypeScript SDK's createFullId function.
/// The full ID is used as the identity for IBE operations.
pub fn create_full_id(package_id: &str, id: &str) -> String {
    let package_id = normalize_hex_string(package_id);
    let id = normalize_hex_string(id);
    format!("{}:{}", package_id, id)
}

/// Normalize hex string by ensuring it starts with 0x and is lowercase
pub fn normalize_hex_string(hex: &str) -> String {
    let trimmed = hex.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        format!("0x{}", &trimmed[2..].to_lowercase())
    } else {
        format!("0x{}", trimmed.to_lowercase())
    }
}

/// Validate hex string format
pub fn is_valid_hex(hex: &str) -> bool {
    let normalized = normalize_hex_string(hex);
    if normalized.len() < 3 {
        return false;
    }
    
    normalized[2..].chars().all(|c| c.is_ascii_hexdigit())
}

/// Validate object ID format (64 hex characters with 0x prefix)
pub fn is_valid_object_id(object_id: &str) -> bool {
    let normalized = normalize_hex_string(object_id);
    normalized.len() == 66 && is_valid_hex(&normalized) // 0x + 64 hex chars
}

/// Validate Sui address format (64 hex characters with 0x prefix)
pub fn is_valid_sui_address(address: &str) -> bool {
    is_valid_object_id(address) // Same format as object ID
}

/// Convert bytes to hex string with 0x prefix
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Convert hex string to bytes
pub fn hex_to_bytes(hex: &str) -> SealResult<Vec<u8>> {
    let normalized = normalize_hex_string(hex);
    hex::decode(&normalized[2..]).map_err(SealError::from)
}

/// Encode bytes as base64 string
pub fn encode_base64(bytes: &[u8]) -> String {
    general_purpose::STANDARD.encode(bytes)
}

/// Decode base64 string to bytes
pub fn decode_base64(encoded: &str) -> SealResult<Vec<u8>> {
    general_purpose::STANDARD.decode(encoded).map_err(SealError::from)
}

/// Get current timestamp in milliseconds
pub fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time should be after UNIX epoch")
        .as_millis() as u64
}

/// Get current timestamp in seconds
pub fn current_timestamp_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time should be after UNIX epoch")
        .as_secs()
}

/// Format timestamp as UTC string
pub fn format_timestamp(timestamp_ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(timestamp_ms as i64)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "Invalid timestamp".to_string())
}

/// Check if timestamp is within acceptable range (not too old or too new)
pub fn is_timestamp_valid(timestamp_ms: u64, tolerance_ms: u64) -> bool {
    let now = current_timestamp_ms();
    let diff = if now > timestamp_ms {
        now - timestamp_ms
    } else {
        timestamp_ms - now
    };
    
    diff <= tolerance_ms
}

/// Generate a random request ID for tracing
pub fn generate_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Sanitize string for logging (remove sensitive data)
pub fn sanitize_for_log(input: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    if input.len() <= keep_prefix + keep_suffix + 3 {
        // String is too short to sanitize meaningfully
        if input.len() <= 8 {
            "*".repeat(input.len())
        } else {
            input.to_string()
        }
    } else {
        format!(
            "{}...{}",
            &input[..keep_prefix],
            &input[input.len() - keep_suffix..]
        )
    }
}

/// Sanitize object ID for logging (keep first 6 and last 4 characters)
pub fn sanitize_object_id(object_id: &str) -> String {
    sanitize_for_log(object_id, 6, 4)
}

/// Sanitize address for logging
pub fn sanitize_address(address: &str) -> String {
    sanitize_object_id(address) // Same format
}

/// Calculate weighted threshold for server selection
/// 
/// Given server weights and a threshold, calculate the minimum
/// weight sum needed for successful decryption.
pub fn calculate_weighted_threshold(
    server_weights: &[u32], 
    threshold: u8
) -> SealResult<u32> {
    if server_weights.is_empty() {
        return Err(SealError::configuration("No servers provided"));
    }
    
    if threshold == 0 {
        return Err(SealError::configuration("Threshold cannot be zero"));
    }
    
    if threshold as usize > server_weights.len() {
        return Err(SealError::InvalidThreshold {
            required: threshold,
            available: server_weights.len() as u8,
        });
    }
    
    // Sort weights in descending order and sum the top `threshold` weights
    let mut sorted_weights = server_weights.to_vec();
    sorted_weights.sort_by(|a, b| b.cmp(a));
    
    Ok(sorted_weights.iter().take(threshold as usize).sum())
}

/// Retry configuration
#[derive(Debug, Clone)]
pub struct RetryConfig {
    /// Maximum number of retries
    pub max_retries: u8,
    
    /// Base delay in milliseconds
    pub base_delay_ms: u64,
    
    /// Maximum delay in milliseconds
    pub max_delay_ms: u64,
    
    /// Backoff multiplier
    pub backoff_multiplier: f64,
    
    /// Add random jitter
    pub jitter: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay_ms: 1000, // 1 second
            max_delay_ms: 30000, // 30 seconds
            backoff_multiplier: 2.0,
            jitter: true,
        }
    }
}

impl RetryConfig {
    /// Calculate delay for a given attempt
    pub fn delay_for_attempt(&self, attempt: u8) -> u64 {
        if attempt == 0 {
            return 0;
        }
        
        let exponential_delay = (self.base_delay_ms as f64 * 
            self.backoff_multiplier.powi(attempt as i32 - 1)) as u64;
        
        let delay = exponential_delay.min(self.max_delay_ms);
        
        if self.jitter {
            // Add ±25% jitter
            let jitter_range = delay / 4;
            let jitter = rand::random::<u64>() % (2 * jitter_range + 1);
            delay.saturating_sub(jitter_range).saturating_add(jitter)
        } else {
            delay
        }
    }
    
    /// Check if we should retry given the attempt number
    pub fn should_retry(&self, attempt: u8) -> bool {
        attempt < self.max_retries
    }
}

/// Simple LRU cache for key caching
#[derive(Debug)]
pub struct LruCache<K, V> {
    capacity: usize,
    map: HashMap<K, (V, u64)>, // Value and access time
}

impl<K, V> LruCache<K, V>
where
    K: std::hash::Hash + Eq + Clone,
    V: Clone,
{
    /// Create new LRU cache with given capacity
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::new(),
        }
    }
    
    /// Get value from cache
    pub fn get(&mut self, key: &K) -> Option<V> {
        if let Some((value, time)) = self.map.get_mut(key) {
            let access_time = current_timestamp_ms();
            *time = access_time;
            Some(value.clone())
        } else {
            None
        }
    }
    
    /// Put value in cache
    pub fn put(&mut self, key: K, value: V) {
        let access_time = current_timestamp_ms();
        
        if self.map.len() >= self.capacity && !self.map.contains_key(&key) {
            // Remove oldest entry
            let oldest_key = self.map
                .iter()
                .min_by_key(|(_, (_, time))| time)
                .map(|(k, _)| k.clone());
            
            if let Some(oldest) = oldest_key {
                self.map.remove(&oldest);
            }
        }
        
        self.map.insert(key, (value, access_time));
    }
    
    /// Remove value from cache
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(value, _)| value)
    }
    
    /// Clear all entries
    pub fn clear(&mut self) {
        self.map.clear();
    }
    
    /// Get cache size
    pub fn len(&self) -> usize {
        self.map.len()
    }
    
    /// Check if cache is empty
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Validate URL format
pub fn is_valid_url(url: &str) -> bool {
    url::Url::parse(url).is_ok()
}

/// Extract domain from URL
pub fn extract_domain(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_full_id() {
        let full_id = create_full_id("0x123abc", "my-file");
        assert_eq!(full_id, "0x123abc:0x6d792d66696c65");
    }
    
    #[test]
    fn test_normalize_hex() {
        assert_eq!(normalize_hex_string("123abc"), "0x123abc");
        assert_eq!(normalize_hex_string("0x123ABC"), "0x123abc");
        assert_eq!(normalize_hex_string("0X123ABC"), "0x123abc");
    }
    
    #[test]
    fn test_hex_validation() {
        assert!(is_valid_hex("0x123abc"));
        assert!(is_valid_hex("123ABC"));
        assert!(!is_valid_hex("0xzxcv"));
        assert!(!is_valid_hex(""));
    }
    
    #[test]
    fn test_object_id_validation() {
        let valid_id = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
        assert!(is_valid_object_id(valid_id));
        
        assert!(!is_valid_object_id("0x123")); // Too short
        assert!(!is_valid_object_id("invalid")); // Not hex
    }
    
    #[test]
    fn test_base64_encoding() {
        let data = b"Hello, World!";
        let encoded = encode_base64(data);
        let decoded = decode_base64(&encoded).unwrap();
        assert_eq!(data, &decoded[..]);
    }
    
    #[test]
    fn test_timestamp_validation() {
        let now = current_timestamp_ms();
        assert!(is_timestamp_valid(now, 1000));
        assert!(is_timestamp_valid(now - 500, 1000));
        assert!(!is_timestamp_valid(now - 2000, 1000));
    }
    
    #[test]
    fn test_sanitize_for_log() {
        let sensitive = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
        let sanitized = sanitize_object_id(sensitive);
        assert_eq!(sanitized, "0x73d0...6db75");
    }
    
    #[test]
    fn test_weighted_threshold() {
        let weights = vec![1, 2, 3, 4, 5];
        let threshold = calculate_weighted_threshold(&weights, 3).unwrap();
        assert_eq!(threshold, 12); // 5 + 4 + 3 = 12
    }
    
    #[test]
    fn test_retry_config() {
        let config = RetryConfig::default();
        
        assert_eq!(config.delay_for_attempt(0), 0);
        assert!(config.delay_for_attempt(1) >= 750); // 1000ms ±25%
        assert!(config.delay_for_attempt(1) <= 1250);
        
        assert!(config.should_retry(2));
        assert!(!config.should_retry(3));
    }
    
    #[test]
    fn test_lru_cache() {
        let mut cache = LruCache::new(2);
        
        cache.put("key1", "value1");
        cache.put("key2", "value2");
        
        assert_eq!(cache.get(&"key1"), Some("value1"));
        assert_eq!(cache.get(&"key2"), Some("value2"));
        
        // Adding third item should evict least recently used
        cache.put("key3", "value3");
        assert_eq!(cache.get(&"key2"), None); // key2 should be evicted
        assert_eq!(cache.get(&"key3"), Some("value3"));
        assert_eq!(cache.get(&"key1"), Some("value1"));
    }
}