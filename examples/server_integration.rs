//! Server integration example
//!
//! This example demonstrates full server integration including:
//! - Custom server configuration
//! - Session key management with Sui wallet
//! - Complete encrypt/decrypt cycle
//! - Error handling and retry logic

use seal_sdk::{
    SealClient, SealClientConfig, EncryptOptions,
    SessionKey, types::KeyServerConfig,
};
use sui_types::base_types::SuiAddress;
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Initialize logging with debug level
    tracing_subscriber::fmt()
        .with_env_filter("seal_sdk=debug,server_integration=info")
        .init();

    println!("🌐 Seal SDK - Server Integration Example");
    println!("========================================");

    // Custom server configuration for production
    let server_configs = vec![
        KeyServerConfig::new("0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75", 3)
            .with_url("https://seal-testnet-1.mystenlabs.com")
            .with_timeout_ms(15000)
            .with_api_key("X-API-Key", "your-api-key-here"),
        KeyServerConfig::new("0xf5d14a62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db76", 2)
            .with_url("https://seal-testnet-2.mystenlabs.com")
            .with_timeout_ms(12000),
        KeyServerConfig::new("0xa1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890", 1)
            .with_url("https://seal-testnet-3.mystenlabs.com")
            .with_timeout_ms(10000),
    ];

    // Create client with custom configuration
    let config = SealClientConfig::new(server_configs)
        .with_verification(true)
        .with_timeout_ms(15000)
        .with_max_retries(5);

    println!("📡 Initializing Seal client with production servers...");
    let client = SealClient::new(config).await?;

    // Example document to encrypt
    let document_content = include_bytes!("../README.md"); // Use README as example data
    let package_id = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
    let document_id = "production-readme-2024";

    println!("🔒 Encrypting production document...");
    println!("   Document size: {} bytes", document_content.len());
    println!("   Package ID: {}", package_id);
    println!("   Document ID: {}", document_id);

    // Perform encryption with metadata
    let encrypt_result = client.encrypt(EncryptOptions {
        package_id: package_id.to_string(),
        id: document_id.to_string(),
        data: document_content.to_vec(),
        aad: Some(format!("seal-sdk-rust-v0.1.0-{}", chrono::Utc::now().timestamp()).into_bytes()),
        threshold: 2, // Require 2 out of 3 servers
    }).await?;

    println!("✅ Encryption completed successfully!");
    println!("   Original size: {} bytes", document_content.len());
    println!("   Encrypted size: {} bytes", encrypt_result.encrypted_object.len());
    println!("   Compression ratio: {:.1}%", 
             (encrypt_result.encrypted_object.len() as f64 / document_content.len() as f64) * 100.0);
    println!("   Servers used: {}", encrypt_result.metadata.key_server_count);

    // For decryption, you would typically:
    // 1. Load or create a Sui keystore
    // 2. Create a session key with appropriate TTL
    // 3. Sign the personal message with Sui wallet
    // 4. Perform decryption

    println!("\n🔐 Setting up decryption flow...");

    // Example Sui address (in production, load from keystore)
    let sui_address = SuiAddress::ZERO;
    
    // Note: In a real application, you would:
    // let keystore = FileBasedKeystore::new(&keystore_path)?;
    // let sui_address = keystore.addresses().next().unwrap();
    
    println!("   Sui address: {}", sui_address);

    // Create session key with 60-minute TTL
    let session_key = SessionKey::new(
        sui_address,
        package_id.to_string(),
        60, // 60 minutes TTL
    );

    let personal_message = session_key.get_personal_message();
    println!("   Personal message length: {} bytes", personal_message.len());
    println!("   Session TTL: 60 minutes");

    // In production, sign the personal message:
    // let signature = keystore.sign(&sui_address, &personal_message)?;
    // session_key.set_personal_message_signature(signature)?;

    println!("\n⚠️  Decryption requires Sui wallet signature:");
    println!("   1. Sign the personal message with your Sui private key");
    println!("   2. Create transaction bytes proving your access rights");
    println!("   3. Call client.decrypt() with session key and tx bytes");

    // Health check all servers
    println!("\n🏥 Checking server health...");
    match client.health_check_all().await {
        Ok(health_results) => {
            for (server_id, response_time) in health_results {
                println!("   ✅ {} - {}ms", &server_id[..10], response_time.as_millis());
            }
        }
        Err(e) => {
            println!("   ⚠️  Some servers may be unhealthy: {}", e);
        }
    }

    // Display final statistics
    let stats = client.get_stats();
    println!("\n📊 Session Statistics:");
    println!("   Total encryptions: {}", stats.encryptions);
    println!("   Total decryptions: {}", stats.decryptions);
    println!("   Cache efficiency: {:.1}%", 
             if stats.cache_hits + stats.cache_misses > 0 {
                 (stats.cache_hits as f64 / (stats.cache_hits + stats.cache_misses) as f64) * 100.0
             } else {
                 0.0
             });

    println!("\n✨ Server integration example completed!");
    println!("💡 Next steps:");
    println!("   • Set up Sui wallet keystore");
    println!("   • Configure API keys for production servers");
    println!("   • Implement transaction building for access control");

    Ok(())
}