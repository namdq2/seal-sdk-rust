//! Predefined server configurations
//!
//! This module provides convenient functions for creating server configurations
//! for different Seal environments (testnet, mainnet, local development).

use crate::types::KeyServerConfig;

/// Get default Mysten Labs testnet servers
/// 
/// These servers are provided by Mysten Labs for testing and development.
/// They should not be used for production applications with sensitive data.
pub fn mysten_testnet_servers() -> Vec<KeyServerConfig> {
    vec![
        KeyServerConfig::new(
            "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75",
            3 // High weight for primary server
        ).with_url("https://seal-testnet-1.mystenlabs.com")
         .with_timeout_ms(15000),
        
        KeyServerConfig::new(
            "0xf5d14a62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db76", 
            2 // Medium weight for secondary server
        ).with_url("https://seal-testnet-2.mystenlabs.com")
         .with_timeout_ms(12000),
        
        KeyServerConfig::new(
            "0xa1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890",
            1 // Lower weight for backup server
        ).with_url("https://seal-testnet-3.mystenlabs.com")
         .with_timeout_ms(10000),
    ]
}

/// Get Mysten Labs mainnet servers (placeholder)
/// 
/// Note: These are placeholder URLs. Replace with actual mainnet servers
/// when they become available.
pub fn mysten_mainnet_servers() -> Vec<KeyServerConfig> {
    vec![
        KeyServerConfig::new(
            "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75",
            5
        ).with_url("https://seal-mainnet-1.mystenlabs.com")
         .with_timeout_ms(20000),
        
        KeyServerConfig::new(
            "0xf5d14a62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db76",
            4
        ).with_url("https://seal-mainnet-2.mystenlabs.com")
         .with_timeout_ms(18000),
        
        KeyServerConfig::new(
            "0xa1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890",
            3
        ).with_url("https://seal-mainnet-3.mystenlabs.com")
         .with_timeout_ms(15000),
         
        KeyServerConfig::new(
            "0x456789abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234",
            2
        ).with_url("https://seal-mainnet-4.mystenlabs.com")
         .with_timeout_ms(15000),
    ]
}

/// Get local development servers
/// 
/// Use these for local development and testing. Assumes you have local
/// Seal servers running on standard ports.
pub fn local_development_servers() -> Vec<KeyServerConfig> {
    vec![
        KeyServerConfig::new(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            1
        ).with_url("http://localhost:8001")
         .with_timeout_ms(5000),
        
        KeyServerConfig::new(
            "0x0000000000000000000000000000000000000000000000000000000000000002",
            1
        ).with_url("http://localhost:8002")
         .with_timeout_ms(5000),
        
        KeyServerConfig::new(
            "0x0000000000000000000000000000000000000000000000000000000000000003",
            1
        ).with_url("http://localhost:8003")
         .with_timeout_ms(5000),
    ]
}

/// Get community-run servers (placeholder)
/// 
/// This would contain community-operated Seal servers.
/// Currently placeholder - would be populated as the ecosystem grows.
pub fn community_servers() -> Vec<KeyServerConfig> {
    vec![
        KeyServerConfig::new(
            "0xc0ffeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            1
        ).with_url("https://seal.community-operator-1.com")
         .with_timeout_ms(15000),
    ]
}

/// Create a balanced server configuration
/// 
/// This helper creates a server configuration that balances performance,
/// reliability, and geographic distribution.
pub fn balanced_server_config() -> Vec<KeyServerConfig> {
    let mut servers = mysten_testnet_servers();
    
    // Add community servers for better decentralization
    servers.extend(community_servers());
    
    // Sort by weight (highest first) for optimal selection
    servers.sort_by(|a, b| b.weight.cmp(&a.weight));
    
    servers
}

/// Get default server configuration based on environment
/// 
/// This function checks environment variables to determine which
/// server set to use by default.
pub fn default_servers() -> Vec<KeyServerConfig> {
    match std::env::var("SEAL_ENVIRONMENT").as_deref() {
        Ok("mainnet") => mysten_mainnet_servers(),
        Ok("local") | Ok("dev") | Ok("development") => local_development_servers(),
        Ok("community") => community_servers(),
        Ok("balanced") => balanced_server_config(),
        _ => mysten_testnet_servers(), // Default to testnet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_testnet_servers() {
        let servers = mysten_testnet_servers();
        assert_eq!(servers.len(), 3);
        
        for server in &servers {
            assert!(server.url.is_some());
            assert!(server.url.as_ref().unwrap().starts_with("https://"));
            assert!(server.weight > 0);
            assert!(server.timeout_ms.unwrap_or(0) > 0);
        }
    }

    #[test]
    fn test_mainnet_servers() {
        let servers = mysten_mainnet_servers();
        assert!(servers.len() >= 3);
        
        // Should have more servers than testnet for production reliability
        assert!(servers.len() >= mysten_testnet_servers().len());
    }

    #[test]
    fn test_local_servers() {
        let servers = local_development_servers();
        assert_eq!(servers.len(), 3);
        
        for server in &servers {
            assert!(server.url.as_ref().unwrap().starts_with("http://localhost:"));
            assert!(server.timeout_ms.unwrap_or(0) < 10000); // Short timeout for local
        }
    }

    #[test]
    fn test_balanced_config() {
        let servers = balanced_server_config();
        assert!(servers.len() > mysten_testnet_servers().len());
        
        // Should be sorted by weight (descending)
        for window in servers.windows(2) {
            assert!(window[0].weight >= window[1].weight);
        }
    }

    #[test]
    fn test_default_servers() {
        // Test without environment variable (should default to testnet)
        std::env::remove_var("SEAL_ENVIRONMENT");
        let servers = default_servers();
        assert_eq!(servers.len(), mysten_testnet_servers().len());
    }

    #[test]
    fn test_environment_based_selection() {
        // Test mainnet selection
        std::env::set_var("SEAL_ENVIRONMENT", "mainnet");
        let servers = default_servers();
        assert!(servers.len() >= 4); // Mainnet should have more servers
        
        // Test local selection
        std::env::set_var("SEAL_ENVIRONMENT", "local");
        let servers = default_servers();
        assert_eq!(servers.len(), 3);
        assert!(servers[0].url.as_ref().unwrap().contains("localhost"));
        
        // Clean up
        std::env::remove_var("SEAL_ENVIRONMENT");
    }
}