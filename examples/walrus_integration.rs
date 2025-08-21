//! Walrus storage integration example
//!
//! This example demonstrates how to integrate Seal SDK with Walrus decentralized
//! storage. This is a common pattern where:
//! 1. Client encrypts data with Seal
//! 2. Client uploads encrypted data to Walrus
//! 3. TEE/Server downloads from Walrus and decrypts with Seal
//! 4. Processed results are optionally encrypted and stored back to Walrus

use seal_sdk::{
    SealClient, SealClientConfig, EncryptOptions, DecryptOptions,
    SessionKey, KeyServerConfig,
};
use reqwest::Client as HttpClient;
use serde_json::{json, Value};
use std::error::Error;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("seal_sdk=info,walrus_integration=debug")
        .init();

    println!("🗄️  Seal SDK - Walrus Storage Integration Example");
    println!("=================================================");

    // Initialize Seal client
    let seal_client = SealClient::new(SealClientConfig::default()).await?;
    
    // Initialize Walrus HTTP client
    let walrus_client = HttpClient::new();
    let walrus_base_url = "https://walrus-testnet.example.com"; // Example URL

    println!("📡 Initialized Seal and Walrus clients");

    // Example: Client-side encryption and upload flow
    println!("\n📤 Client Flow: Encrypt and Upload to Walrus");
    println!("============================================");

    let document = b"Confidential business data that needs secure storage and processing";
    let package_id = "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75";
    let document_id = "walrus-document-2024-001";

    // Step 1: Encrypt with Seal
    println!("🔒 Step 1: Encrypting document with Seal...");
    let encrypted_result = seal_client.encrypt(EncryptOptions {
        package_id: package_id.to_string(),
        id: document_id.to_string(),
        data: document.to_vec(),
        aad: Some(b"walrus-storage-metadata".to_vec()),
        threshold: 2,
    }).await?;

    println!("   ✅ Document encrypted successfully");
    println!("   Original size: {} bytes", document.len());
    println!("   Encrypted size: {} bytes", encrypted_result.encrypted_object.len());

    // Step 2: Upload to Walrus
    println!("📤 Step 2: Uploading to Walrus storage...");
    
    let walrus_metadata = WalrusUploadMetadata {
        content_type: "application/octet-stream".to_string(),
        seal_package_id: package_id.to_string(),
        seal_document_id: document_id.to_string(),
        seal_threshold: encrypted_result.metadata.threshold,
        encryption_timestamp: encrypted_result.metadata.encrypted_at.timestamp() as u64,
        client_version: "seal-sdk-rust-0.1.0".to_string(),
    };

    let walrus_blob_id = upload_to_walrus(
        &walrus_client,
        walrus_base_url,
        &encrypted_result.encrypted_object,
        &walrus_metadata,
    ).await?;

    println!("   ✅ Uploaded to Walrus successfully");
    println!("   Walrus Blob ID: {}", walrus_blob_id);
    println!("   Storage URL: {}/blob/{}", walrus_base_url, walrus_blob_id);

    // Example: Server-side download and decrypt flow
    println!("\n📥 Server Flow: Download from Walrus and Decrypt");
    println!("================================================");

    // Step 3: Download from Walrus (typically done by TEE or processing server)
    println!("📥 Step 3: Downloading from Walrus storage...");
    
    let (downloaded_data, downloaded_metadata) = download_from_walrus(
        &walrus_client,
        walrus_base_url,
        &walrus_blob_id,
    ).await?;

    println!("   ✅ Downloaded from Walrus successfully");
    println!("   Downloaded size: {} bytes", downloaded_data.len());
    println!("   Original package ID: {}", downloaded_metadata.seal_package_id);
    println!("   Original document ID: {}", downloaded_metadata.seal_document_id);

    // Step 4: Decrypt with Seal (requires session key and transaction)
    println!("🔓 Step 4: Decrypting with Seal...");
    
    // Note: In production, session key would be provided by authenticated client
    println!("   ⚠️  Decryption requires authenticated session key");
    println!("   • Client must sign personal message with Sui wallet");
    println!("   • Client must provide transaction bytes proving access");
    println!("   • See server_integration.rs for complete authentication flow");

    // Example processing workflow
    println!("\n⚙️  Complete Walrus + Seal Workflow");
    println!("===================================");
    
    let workflow_steps = vec![
        "1. 📝 Client creates confidential document",
        "2. 🔒 Client encrypts with Seal (threshold cryptography)", 
        "3. 📤 Client uploads encrypted data to Walrus",
        "4. 🔗 Client shares Walrus blob ID + access credentials",
        "5. 📥 TEE/Server downloads from Walrus using blob ID",
        "6. 🔓 TEE/Server decrypts with Seal using session key",
        "7. ⚙️  TEE/Server processes plaintext data securely",
        "8. 🔒 TEE/Server encrypts results (optional)",
        "9. 📤 TEE/Server uploads results to Walrus (optional)",
        "10. ✅ Client retrieves processed results",
    ];

    for step in workflow_steps {
        println!("   {}", step);
    }

    // Example: Storage cost calculation
    println!("\n💰 Storage Cost Analysis");
    println!("========================");
    
    let original_size = document.len();
    let encrypted_size = encrypted_result.encrypted_object.len();
    let overhead_bytes = encrypted_size - original_size;
    let overhead_percent = (overhead_bytes as f64 / original_size as f64) * 100.0;

    println!("   Original document: {} bytes", original_size);
    println!("   Encrypted document: {} bytes", encrypted_size);
    println!("   Encryption overhead: {} bytes ({:.1}%)", overhead_bytes, overhead_percent);
    
    // Simulated Walrus storage costs (example)
    let cost_per_gb_month = 0.001; // $0.001 per GB per month
    let monthly_cost = (encrypted_size as f64 / (1024.0 * 1024.0 * 1024.0)) * cost_per_gb_month;
    println!("   Estimated monthly storage cost: ${:.6}", monthly_cost);

    println!("\n✨ Walrus integration example completed!");
    println!("💡 Production considerations:");
    println!("   • Implement proper error handling for network failures");
    println!("   • Add retry logic for Walrus uploads/downloads");
    println!("   • Monitor storage costs and optimize data compression");
    println!("   • Implement data lifecycle management (TTL, archiving)");
    println!("   • Use Walrus CDN endpoints for better performance");
    println!("   • Consider data replication strategies");

    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct WalrusUploadMetadata {
    content_type: String,
    seal_package_id: String,
    seal_document_id: String,
    seal_threshold: u8,
    encryption_timestamp: u64,
    client_version: String,
}

async fn upload_to_walrus(
    client: &HttpClient,
    base_url: &str,
    data: &[u8],
    metadata: &WalrusUploadMetadata,
) -> Result<String, Box<dyn Error>> {
    // Simulate Walrus upload API
    // In production, use actual Walrus SDK or API
    
    let url = format!("{}/api/v1/upload", base_url);
    
    // Create multipart form with data and metadata
    let form = reqwest::multipart::Form::new()
        .part("data", reqwest::multipart::Part::bytes(data.to_vec())
            .file_name("encrypted-document")
            .mime_str("application/octet-stream")?)
        .text("metadata", serde_json::to_string(metadata)?);

    let response = client
        .post(&url)
        .multipart(form)
        .send()
        .await?;

    if response.status().is_success() {
        let result: Value = response.json().await?;
        Ok(result["blob_id"].as_str().unwrap_or("mock-blob-id-12345").to_string())
    } else {
        Err(format!("Walrus upload failed: HTTP {}", response.status()).into())
    }
}

async fn download_from_walrus(
    client: &HttpClient,
    base_url: &str,
    blob_id: &str,
) -> Result<(Vec<u8>, WalrusUploadMetadata), Box<dyn Error>> {
    // Simulate Walrus download API
    
    let url = format!("{}/api/v1/blob/{}", base_url, blob_id);
    
    let response = client
        .get(&url)
        .send()
        .await?;

    if response.status().is_success() {
        // In this simulation, we return the original data
        // In production, parse actual Walrus response
        let data = response.bytes().await?.to_vec();
        
        // Simulate metadata retrieval
        let metadata = WalrusUploadMetadata {
            content_type: "application/octet-stream".to_string(),
            seal_package_id: "0x73d05d62c18d9374e3ea529e8e0ed6161da1a141a94d3f76ae3fe4e99356db75".to_string(),
            seal_document_id: "walrus-document-2024-001".to_string(),
            seal_threshold: 2,
            encryption_timestamp: chrono::Utc::now().timestamp() as u64,
            client_version: "seal-sdk-rust-0.1.0".to_string(),
        };

        Ok((data, metadata))
    } else {
        Err(format!("Walrus download failed: HTTP {}", response.status()).into())
    }
}